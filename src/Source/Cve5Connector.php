<?php

namespace GlpiPlugin\Vulnwatch\Source;

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Cve;
use GlpiPlugin\Vulnwatch\Http\SafeHttpClient;
use GlpiPlugin\Vulnwatch\Logger;

/**
 * Enregistrements CVE au format 5 (CVE.org) : produits et versions déclarés par le CNA
 * (souvent l'éditeur) et enrichissements de la CISA (conteneur ADP « Vulnrichment », avec CPE).
 *
 * Utilisé seulement quand la NVD n'a pas (encore) de critères CPE pour la CVE : depuis 2024,
 * beaucoup de CVE restent longtemps sans analyse NVD. Les critères importés portent la source
 * « cve5-adp » ou « cve5-cna » et sont supprimés dès que la NVD publie les siens.
 */
final class Cve5Connector implements SourceConnectorInterface
{
    public function __construct(private ?SafeHttpClient $client = null)
    {
    }

    public function getKey(): string
    {
        return 'cve5';
    }

    public function getLabel(): string
    {
        return __('CVE.org (format CVE 5) – données éditeur et CISA Vulnrichment', 'vulnwatch');
    }

    public function isEnabled(): bool
    {
        return Config::getBool('cve5_enabled');
    }

    public function describeOutboundData(): string
    {
        return sprintf(__('GET %s/CVE-AAAA-NNNN (identifiant CVE uniquement), seulement pour les CVE sans critères NVD.', 'vulnwatch'), Config::get('cve5_url'));
    }

    public function run(int $budget): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        if (!$this->isEnabled()) {
            return ['ok' => true, 'done' => 0, 'errors' => 0, 'message' => 'désactivé'];
        }
        // CVE sans critère NVD : absente de la NVD, ou présente mais pas encore analysée
        $withNvd = [];
        foreach ($DB->request(['SELECT' => ['plugin_vulnwatch_cves_id'], 'DISTINCT' => true, 'FROM' => 'glpi_plugin_vulnwatch_criteria', 'WHERE' => ['source' => 'nvd']]) as $r) {
            $withNvd[(int) $r['plugin_vulnwatch_cves_id']] = true;
        }
        $todo = [];
        foreach ($DB->request(['SELECT' => ['id', 'cve_id', 'cve5_status', 'cve5_fetched_at', 'nvd_status'], 'FROM' => Cve::TABLE,
            'WHERE' => ['nvd_status' => ['ok', 'not_found', 'error']], 'ORDER' => ['cve5_fetched_at ASC']]) as $r) {
            if (isset($withNvd[(int) $r['id']])) {
                continue;
            }
            $age = $r['cve5_fetched_at'] ? time() - strtotime($r['cve5_fetched_at']) : PHP_INT_MAX;
            $due = match ($r['cve5_status']) {
                'pending' => true,
                'error'   => $age > 3600,
                default   => $age > 86400, // ok / not_found : une fois par jour tant que la NVD n'a rien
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
                $resp = $client->get(rtrim(Config::get('cve5_url'), '/') . '/' . rawurlencode($r['cve_id']), ['Accept' => 'application/json']);
                if ($resp['status'] === 404) {
                    self::mark((int) $r['id'], 'not_found', 'CVE absente de CVE.org (réservée ou rejetée)');
                    $done++;
                    continue;
                }
                if ($resp['status'] !== 200) {
                    throw new \RuntimeException('HTTP ' . $resp['status']);
                }
                self::importRecord((int) $r['id'], json_decode($resp['body'], true, 64, JSON_THROW_ON_ERROR));
                $done++;
            } catch (\Throwable $e) {
                $errors++;
                self::mark((int) $r['id'], 'error', mb_substr($e->getMessage(), 0, 500));
                Logger::log('CVE 5 ' . $r['cve_id'] . ' : ' . $e->getMessage());
            }
        }
        return ['ok' => $errors === 0, 'done' => $done, 'errors' => $errors, 'message' => "$done enregistrement(s) CVE 5 lus, $errors erreur(s)"];
    }

    private static function mark(int $pk, string $status, ?string $error = null): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $DB->update(Cve::TABLE, ['cve5_status' => $status, 'cve5_error' => $error, 'cve5_fetched_at' => date('Y-m-d H:i:s')], ['id' => $pk]);
    }

    /** Importe un enregistrement CVE 5 : critères (si la NVD n'en a pas), et à défaut de NVD, description et CVSS. */
    public static function importRecord(int $pk, array $record): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $state = strtoupper((string) ($record['cveMetadata']['state'] ?? 'PUBLISHED'));
        if ($state === 'REJECTED') {
            $DB->delete('glpi_plugin_vulnwatch_criteria', ['plugin_vulnwatch_cves_id' => $pk, 'source' => ['cve5-adp', 'cve5-cna']]);
            self::mark($pk, 'not_found', 'CVE rejetée par CVE.org');
            $DB->update('glpi_plugin_vulnwatch_cves', ['vuln_status' => 'Rejected'], ['id' => $pk]);
            return 0;
        }
        $containers = $record['containers'] ?? [];
        $criteria = self::extractCriteria($containers);

        $hasNvd = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_criteria',
            'WHERE' => ['plugin_vulnwatch_cves_id' => $pk, 'source' => 'nvd']])->current()['c'] > 0;
        $DB->delete('glpi_plugin_vulnwatch_criteria', ['plugin_vulnwatch_cves_id' => $pk, 'source' => ['cve5-adp', 'cve5-cna']]);
        if (!$hasNvd) {
            foreach ($criteria as $c) {
                $DB->insert('glpi_plugin_vulnwatch_criteria', ['plugin_vulnwatch_cves_id' => $pk] + $c);
            }
        }

        // Description et CVSS seulement si la NVD n'en fournit pas
        $cve = Cve::getById($pk) ?? [];
        $upd = ['cve5_status' => 'ok', 'cve5_error' => null, 'cve5_fetched_at' => date('Y-m-d H:i:s')];
        if (empty($cve['description'])) {
            foreach ($containers['cna']['descriptions'] ?? [] as $d) {
                if (str_starts_with((string) ($d['lang'] ?? ''), 'en')) {
                    $upd['description'] = mb_substr((string) $d['value'], 0, 8000);
                    break;
                }
            }
        }
        if (($cve['cvss_score'] ?? null) === null) {
            [$score, $ver, $vec, $sev, $src] = self::pickCvss($containers);
            if ($score !== null) {
                $upd += ['cvss_score' => $score, 'cvss_version' => $ver, 'cvss_vector' => $vec, 'severity' => $sev, 'cvss_source' => $src];
            }
        }
        $DB->update(Cve::TABLE, $upd, ['id' => $pk]);
        return $hasNvd ? 0 : count($criteria);
    }

    /**
     * Convertit les blocs « affected » (ADP CISA d'abord, puis CNA) en critères d'applicabilité.
     * Sans CPE, vendor/product sont déduits du texte du CNA : le critère porte une condition
     * qui force « À vérifier ».
     * @return list<array<string,mixed>>
     */
    public static function extractCriteria(array $containers): array
    {
        $blocks = [];
        foreach ($containers['adp'] ?? [] as $adp) {
            if (strtoupper((string) ($adp['providerMetadata']['shortName'] ?? '')) === 'CISA-ADP') {
                foreach ($adp['affected'] ?? [] as $a) {
                    $blocks[] = ['cve5-adp', $a];
                }
            }
        }
        foreach ($containers['cna']['affected'] ?? [] as $a) {
            $blocks[] = ['cve5-cna', $a];
        }
        $out = [];
        $seen = [];
        foreach ($blocks as [$source, $a]) {
            $products = [];
            foreach ($a['cpes'] ?? [] as $cpeString) {
                $cpe = Cpe::parse((string) $cpeString);
                if ($cpe !== null) {
                    $products[] = [$cpe['part'], $cpe['vendor'], $cpe['product'], $cpe['version'], (string) $cpeString, false];
                }
            }
            if ($products === []) {
                $vendor = self::slug((string) ($a['vendor'] ?? ''));
                $product = self::slug((string) ($a['product'] ?? ($a['packageName'] ?? '')));
                if ($vendor === '' || $product === '' || in_array($vendor, ['n_a', 'na', 'unknown'], true) || in_array($product, ['n_a', 'na', 'unknown'], true)) {
                    continue;
                }
                $products[] = ['a', $vendor, $product, '*', 'cve5:' . $vendor . ':' . $product, true];
            }
            foreach ($products as [$part, $vendor, $product, $cpeVersion, $label, $inferred]) {
                foreach (self::ranges($a, $cpeVersion) as $range) {
                    $key = $vendor . '|' . $product . '|' . json_encode($range);
                    if (isset($seen[$key])) {
                        continue; // même plage déjà fournie par la CISA
                    }
                    $seen[$key] = true;
                    $conds = $range['_conds'];
                    unset($range['_conds']);
                    if ($inferred) {
                        $conds[] = 'Produit déduit du nom déclaré par le CNA (« ' . ($a['vendor'] ?? '') . ' / ' . ($a['product'] ?? '') . ' ») : pas de CPE';
                    }
                    $out[] = [
                        'source' => $source, 'config_index' => 0, 'node_index' => 0,
                        'criteria' => mb_substr($label, 0, 512), 'part' => $part, 'vendor' => $vendor, 'product' => $product,
                        'cpe_update' => '*', 'target_sw' => '*', 'target_hw' => '*', 'is_vulnerable' => 1,
                        'conditions' => $conds === [] ? null : implode("\n", $conds),
                    ] + $range;
                }
            }
        }
        return $out;
    }

    /** @return list<array<string,mixed>> */
    private static function ranges(array $a, string $cpeVersion): array
    {
        $base = ['cpe_version' => '*', 'version_start_including' => null, 'version_start_excluding' => null,
            'version_end_including' => null, 'version_end_excluding' => null, '_conds' => []];
        $isWild = static fn($v) => $v === null || in_array(trim((string) $v), ['', '*', '0', '-', 'n/a', 'unspecified'], true);
        $out = [];
        foreach ($a['versions'] ?? [] as $v) {
            if (($v['status'] ?? '') !== 'affected') {
                continue;
            }
            $type = strtolower((string) ($v['versionType'] ?? ''));
            if ($type === 'git') {
                continue; // empreintes de commit : rien à comparer dans l'inventaire
            }
            $r = $base;
            $version = (string) ($v['version'] ?? '');
            if (isset($v['lessThan']) || isset($v['lessThanOrEqual'])) {
                if (!$isWild($version)) {
                    $r['version_start_including'] = $version;
                }
                if (isset($v['lessThan']) && !$isWild($v['lessThan'])) {
                    $r['version_end_excluding'] = (string) $v['lessThan'];
                } elseif (isset($v['lessThanOrEqual']) && !$isWild($v['lessThanOrEqual'])) {
                    $r['version_end_including'] = (string) $v['lessThanOrEqual'];
                }
            } elseif (!$isWild($version)) {
                $r['cpe_version'] = $version;
            }
            if (!empty($v['changes'])) {
                $r['_conds'][] = 'La source décrit des changements de statut à l\'intérieur de la plage (non interprétés)';
            }
            $out[] = $r;
        }
        if ($out === []) {
            if (($a['defaultStatus'] ?? '') === 'affected' || $cpeVersion !== '*') {
                $r = $base;
                if ($cpeVersion !== '*' && $cpeVersion !== '-') {
                    $r['cpe_version'] = $cpeVersion;
                }
                $out[] = $r;
            }
        }
        return $out;
    }

    private static function slug(string $s): string
    {
        $s = strtolower(trim($s));
        $s = preg_replace('/\s+/', '_', $s) ?? $s;
        return preg_replace('/[^a-z0-9_.\-+]/', '', $s) ?? $s;
    }

    /** @return array{0:?float,1:?string,2:?string,3:?string,4:?string} */
    public static function pickCvss(array $containers): array
    {
        $sources = [['CNA', $containers['cna']['metrics'] ?? []]];
        foreach ($containers['adp'] ?? [] as $adp) {
            $sources[] = [(string) ($adp['providerMetadata']['shortName'] ?? 'ADP'), $adp['metrics'] ?? []];
        }
        foreach (['cvssV3_1', 'cvssV4_0', 'cvssV3_0', 'cvssV2_0'] as $key) {
            foreach ($sources as [$src, $metrics]) {
                foreach ($metrics as $m) {
                    if (isset($m[$key]['baseScore'])) {
                        $d = $m[$key];
                        $sev = $d['baseSeverity'] ?? null;
                        return [(float) $d['baseScore'], (string) ($d['version'] ?? ''), (string) ($d['vectorString'] ?? ''), $sev ? strtoupper($sev) : null, $src];
                    }
                }
            }
        }
        return [null, null, null, null, null];
    }
}
