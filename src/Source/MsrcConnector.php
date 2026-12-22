<?php

namespace GlpiPlugin\Vulnwatch\Source;

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Cve;
use GlpiPlugin\Vulnwatch\Http\SafeHttpClient;
use GlpiPlugin\Vulnwatch\Inventory;
use GlpiPlugin\Vulnwatch\Logger;
use GlpiPlugin\Vulnwatch\Matching\WindowsBuild;

/**
 * Bulletins de sécurité Microsoft (avis CSAF du MSRC, un fichier par CVE) :
 * pour chaque version de Windows touchée, le build qui corrige et la KB correspondante.
 * Interrogé seulement pour les CVE Windows et seulement si l'inventaire compte des postes Windows.
 */
final class MsrcConnector implements SourceConnectorInterface
{
    public const TABLE = 'glpi_plugin_vulnwatch_msrcfixes';

    public function __construct(private ?SafeHttpClient $client = null)
    {
    }

    public function getKey(): string
    {
        return 'msrc';
    }

    public function getLabel(): string
    {
        return __('Bulletins Microsoft (MSRC)', 'vulnwatch');
    }

    public function isEnabled(): bool
    {
        return Config::getBool('msrc_enabled');
    }

    public function describeOutboundData(): string
    {
        return sprintf(__('GET %s/AAAA/msrc_cve-aaaa-nnnn.json (identifiant CVE uniquement), seulement pour les CVE Windows et si des postes Windows sont inventoriés.', 'vulnwatch'), Config::get('msrc_url'));
    }

    public function run(int $budget): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        if (!$this->isEnabled()) {
            return ['ok' => true, 'done' => 0, 'errors' => 0, 'message' => 'désactivé'];
        }
        if (!Inventory::hasWindowsAssets()) {
            return ['ok' => true, 'done' => 0, 'errors' => 0, 'message' => 'aucun poste Windows inventorié'];
        }
        $todo = [];
        foreach ($DB->request(['SELECT' => ['id', 'cve_id', 'msrc_status', 'msrc_fetched_at'], 'FROM' => Cve::TABLE,
            'WHERE' => ['id' => self::windowsCveIds()], 'ORDER' => ['msrc_fetched_at ASC']]) as $r) {
            $age = $r['msrc_fetched_at'] ? time() - strtotime($r['msrc_fetched_at']) : PHP_INT_MAX;
            $due = match ($r['msrc_status']) {
                'pending' => true,
                'error'   => $age > 3600,
                'ok'      => $age > 86400,       // Microsoft révise ses bulletins (nouveaux produits, KB remplacées)
                default   => $age > 7 * 86400,   // not_found
            };
            if ($due) {
                $todo[] = $r;
            }
            if (count($todo) >= max(1, $budget)) {
                break;
            }
        }
        $client = $this->client ?? new SafeHttpClient();
        $done = $errors = 0;
        foreach ($todo as $r) {
            try {
                $doc = $this->fetch($client, (string) $r['cve_id']);
                if ($doc === null) {
                    $DB->update(Cve::TABLE, ['msrc_status' => 'not_found', 'msrc_error' => 'Aucun bulletin Microsoft pour cette CVE', 'msrc_fetched_at' => date('Y-m-d H:i:s')], ['id' => $r['id']]);
                } else {
                    self::store((int) $r['id'], self::parseCsaf($doc));
                    $DB->update(Cve::TABLE, ['msrc_status' => 'ok', 'msrc_error' => null, 'msrc_fetched_at' => date('Y-m-d H:i:s')], ['id' => $r['id']]);
                }
                $done++;
            } catch (\Throwable $e) {
                $errors++;
                // Les correctifs déjà connus sont conservés : une panne ne fait rien passer à « corrigé »
                $DB->update(Cve::TABLE, ['msrc_status' => 'error', 'msrc_error' => mb_substr($e->getMessage(), 0, 500), 'msrc_fetched_at' => date('Y-m-d H:i:s')], ['id' => $r['id']]);
                Logger::log('MSRC ' . $r['cve_id'] . ' : ' . $e->getMessage());
            }
        }
        return ['ok' => $errors === 0, 'done' => $done, 'errors' => $errors, 'message' => "$done bulletin(s) Microsoft lus, $errors erreur(s)"];
    }

    /**
     * CVE susceptibles de toucher Windows : critère microsoft:windows*, ou aucune donnée de produit
     * mais une description qui cite Windows (NVD en retard).
     * @return list<int>
     */
    public static function windowsCveIds(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $ids = [];
        foreach ($DB->request(['SELECT' => ['plugin_vulnwatch_cves_id'], 'DISTINCT' => true, 'FROM' => 'glpi_plugin_vulnwatch_criteria',
            'WHERE' => ['vendor' => 'microsoft', 'product' => ['LIKE', 'windows%']]]) as $r) {
            $ids[(int) $r['plugin_vulnwatch_cves_id']] = true;
        }
        $withCriteria = [];
        foreach ($DB->request(['SELECT' => ['plugin_vulnwatch_cves_id'], 'DISTINCT' => true, 'FROM' => 'glpi_plugin_vulnwatch_criteria']) as $r) {
            $withCriteria[(int) $r['plugin_vulnwatch_cves_id']] = true;
        }
        foreach ($DB->request(['SELECT' => ['id'], 'FROM' => Cve::TABLE, 'WHERE' => ['description' => ['LIKE', '%Windows%']]]) as $r) {
            if (!isset($withCriteria[(int) $r['id']])) {
                $ids[(int) $r['id']] = true;
            }
        }
        return $ids === [] ? [0] : array_keys($ids);
    }

    /** @return array<string,mixed>|null null si Microsoft n'a pas de bulletin pour cette CVE */
    private function fetch(SafeHttpClient $client, string $cveId): ?array
    {
        $year = (int) substr($cveId, 4, 4);
        // Le dossier est l'année de publication : en général celle de l'identifiant, parfois la suivante
        foreach ([$year, $year + 1] as $y) {
            $url = rtrim(Config::get('msrc_url'), '/') . '/' . $y . '/msrc_' . strtolower($cveId) . '.json';
            $resp = $client->get($url, ['Accept' => 'application/json']);
            if ($resp['status'] === 404) {
                continue;
            }
            if ($resp['status'] !== 200) {
                throw new \RuntimeException('HTTP ' . $resp['status']);
            }
            return json_decode($resp['body'], true, 128, JSON_THROW_ON_ERROR);
        }
        return null;
    }

    /**
     * Avis CSAF du MSRC → correctifs Windows par produit.
     * @return list<array{product:string, family:string, arch:string, base_build:string, fixed_build:string, kb:?string, url:?string, branch:string}>
     */
    public static function parseCsaf(array $doc): array
    {
        // Produits : « Windows 11 Version 23H2 for x64-based Systems » → plage « <10.0.22631.7219 » (product_id)
        $ranges = [];
        $walk = static function (array $branches, ?string $productName) use (&$walk, &$ranges): void {
            foreach ($branches as $b) {
                $cat = (string) ($b['category'] ?? '');
                $name = (string) ($b['name'] ?? '');
                $current = $cat === 'product_name' ? $name : $productName;
                if ($cat === 'product_version_range' && $productName !== null && isset($b['product']['product_id'])
                    && preg_match('/^<\s*(\d+\.\d+\.\d+\.\d+)$/', $name, $m)) {
                    $ranges[(string) $b['product']['product_id']] = [$productName, $m[1]];
                }
                if (!empty($b['branches']) && is_array($b['branches'])) {
                    $walk($b['branches'], $current);
                }
            }
        };
        $walk($doc['product_tree']['branches'] ?? [], null);

        $out = [];
        foreach ($doc['vulnerabilities'] ?? [] as $v) {
            $affected = array_flip(array_map('strval', $v['product_status']['known_affected'] ?? []));
            $fixes = [];
            foreach ($v['remediations'] ?? [] as $rem) {
                if (($rem['category'] ?? '') !== 'vendor_fix') {
                    continue;
                }
                $details = (string) ($rem['details'] ?? '');
                $build = preg_match('/^(\d+\.\d+\.\d+\.\d+):/', $details, $m) ? $m[1] : null;
                $url = (string) ($rem['url'] ?? '');
                $kb = preg_match('~/help/(\d{6,8})\b~', $url, $m) || preg_match('/\bKB(\d{6,8})\b/i', $details, $m) ? $m[1] : null;
                // Filière : mise à jour standard (redémarrage) ou hotpatch (builds différents, même mois)
                $branch = preg_match('/hotpatch/i', $details) ? 'hotpatch' : 'standard';
                foreach ($rem['product_ids'] ?? [] as $pid) {
                    $fixes[(string) $pid][] = ['build' => $build, 'kb' => $kb, 'url' => $url !== '' ? $url : null, 'branch' => $branch];
                }
            }
            foreach ($ranges as $pid => [$product, $bound]) {
                if ($affected !== [] && !isset($affected[$pid])) {
                    continue;
                }
                $w = WindowsBuild::fromMsrcProduct($product);
                if ($w === null) {
                    continue;
                }
                $productBranch = preg_match('/hotpatch/i', $product) ? 'hotpatch' : null;
                foreach ($fixes[$pid] ?? [['build' => null, 'kb' => null, 'url' => null, 'branch' => 'standard']] as $fix) {
                    $fixed = $fix['build'] ?? $bound;
                    $base = WindowsBuild::base($fixed);
                    if ($base === null) {
                        continue;
                    }
                    $branch = $productBranch ?? $fix['branch'];
                    $k = WindowsBuild::key($w['family'], $base, $w['arch']) . '|' . $branch;
                    // Server Core et installation complète partagent le même build : une seule ligne par filière
                    $out[$k] ??= ['product' => mb_substr(trim(preg_replace('/\s*\((Server Core installation|Hotpatch)\)/i', '', $product) ?? $product), 0, 255),
                        'family' => $w['family'], 'arch' => $w['arch'], 'base_build' => $base, 'fixed_build' => $fixed,
                        'kb' => $fix['kb'], 'url' => $fix['url'], 'branch' => $branch];
                }
            }
        }
        return array_values($out);
    }

    /** @param list<array<string,mixed>> $fixes */
    public static function store(int $cvePk, array $fixes): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $DB->delete(self::TABLE, ['plugin_vulnwatch_cves_id' => $cvePk]);
        $now = date('Y-m-d H:i:s');
        foreach ($fixes as $f) {
            $DB->insert(self::TABLE, ['plugin_vulnwatch_cves_id' => $cvePk, 'date_mod' => $now] + $f);
        }
    }
}
