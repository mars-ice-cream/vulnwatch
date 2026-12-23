<?php

namespace GlpiPlugin\Vulnwatch\Source;

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Http\SafeHttpClient;
use GlpiPlugin\Vulnwatch\Logger;

/**
 * Mode « par produit du parc » (option, désactivé par défaut).
 *
 * Pour chaque produit reconnu dans l'inventaire (association automatique ou validée),
 * demande à la NVD toutes les CVE de ce produit, puis les rafraîchit périodiquement.
 * Une vieille faille que personne ne cite plus remonte ainsi quand même.
 *
 * Données transmises : « éditeur:produit » au format CPE (ex. rarlab:winrar).
 * Jamais de version, de nom de machine ni d'entité. Les associations seulement
 * proposées (devinées) ne sont pas envoyées.
 */
final class NvdProductConnector implements SourceConnectorInterface
{
    public const TABLE = 'glpi_plugin_vulnwatch_productscans';

    public function __construct(private ?SafeHttpClient $client = null)
    {
    }

    public function getKey(): string
    {
        return 'nvd_product';
    }

    public function getLabel(): string
    {
        return __('NVD – CVE par produit du parc', 'vulnwatch');
    }

    public function isEnabled(): bool
    {
        return Config::getBool('nvd_enabled') && Config::getBool('nvd_product_scan');
    }

    public function describeOutboundData(): string
    {
        return self::source() === 'dictionary'
            ? sprintf(__('GET %s?virtualMatchString=cpe:2.3:*:éditeur:produit&startIndex=… : uniquement les produits du dictionnaire livré avec le plugin (liste figée, la même pour tous), présents ou non dans le parc : rien ne révèle le contenu du parc ; en-tête apiKey si configurée.', 'vulnwatch'), NvdConnector::apiUrl())
            : sprintf(__('GET %s?virtualMatchString=cpe:2.3:*:éditeur:produit&startIndex=… : la liste des produits reconnus dans le parc (associations automatiques ou validées), sans version, machine ni entité ; en-tête apiKey si configurée.', 'vulnwatch'), NvdConnector::apiUrl());
    }

    /** « dictionary » (défaut : catalogue figé, ne révèle rien du parc) ou « inventory » (produits reconnus dans le parc). */
    public static function source(): string
    {
        return Config::get('nvd_product_source') === 'inventory' ? 'inventory' : 'dictionary';
    }

    /** Produits à interroger selon la source choisie. @return list<array{vendor:string, product:string}> */
    public static function products(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $out = [];
        if (self::source() === 'dictionary') {
            foreach (\GlpiPlugin\Vulnwatch\Matching\Dictionary::cpes() as $cpe) {
                [$v, $p] = array_pad(explode(':', $cpe, 2), 2, '');
                if (preg_match('/^[a-z0-9._\\-~%!&]+$/', $v) && preg_match('/^[a-z0-9._\\-~%!&]+$/', $p)) {
                    $out[] = ['vendor' => $v, 'product' => $p];
                }
            }
            return $out;
        }
        return self::productsFromInventory();
    }

    /** Produits reconnus dans le parc : associations automatiques ou validées. @return list<array{vendor:string, product:string}> */
    public static function productsFromInventory(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $out = [];
        foreach ($DB->request(['SELECT' => ['vendor', 'product'], 'DISTINCT' => true, 'FROM' => 'glpi_plugin_vulnwatch_mappings',
            'WHERE' => ['status' => ['auto', 'validated']], 'ORDER' => ['vendor', 'product']]) as $r) {
            // Jeu de caractères CPE uniquement : rien d'autre ne part vers la NVD
            if (preg_match('/^[a-z0-9._\\-~%!&]+$/i', $r['vendor']) && preg_match('/^[a-z0-9._\\-~%!&]+$/i', $r['product'])) {
                $out[] = ['vendor' => strtolower($r['vendor']), 'product' => strtolower($r['product'])];
            }
        }
        return $out;
    }

    /** Échappement CPE 2.3 (chaîne formatée) : tout caractère hors [a-z0-9._-] est précédé d'une barre oblique inverse. */
    public static function cpeEscape(string $s): string
    {
        return (string) preg_replace('/([^a-z0-9._\-])/i', '\\\\$1', $s);
    }

    public function run(int $budget): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        if (!$this->isEnabled()) {
            return ['ok' => true, 'done' => 0, 'errors' => 0, 'message' => 'désactivé'];
        }
        $now = time();
        $refresh = max(1, Config::getInt('nvd_product_refresh_days')) * 86400;
        $state = [];
        foreach ($DB->request(['FROM' => self::TABLE]) as $s) {
            $state[$s['vendor'] . ':' . $s['product']] = $s;
        }
        // Ordre : reprises en cours, jamais interrogés, puis les plus anciens
        $todo = [];
        foreach (self::products() as $p) {
            $k = $p['vendor'] . ':' . $p['product'];
            $s = $state[$k] ?? null;
            $age = $s && $s['date_scan'] ? $now - strtotime($s['date_scan']) : PHP_INT_MAX;
            $due = $s === null || (int) $s['start_index'] > 0
                || ($s['status'] === 'ok' && $age > $refresh) || ($s['status'] === 'error' && $age > 3600);
            if ($due) {
                $todo[] = $p + ['rank' => $s === null ? 1 : ((int) $s['start_index'] > 0 ? 0 : 2), 'age' => $age];
            }
        }
        usort($todo, static fn($a, $b) => [$a['rank'], -$a['age']] <=> [$b['rank'], -$b['age']]);

        $client = $this->client ?? new SafeHttpClient();
        $delay = Config::get('nvd_api_key') !== '' ? 700000 : 6200000; // limites publiques NVD
        $headers = ['Accept' => 'application/json'] + (Config::get('nvd_api_key') !== '' ? ['apiKey' => Config::get('nvd_api_key')] : []);
        $requests = $done = $errors = $products = 0;
        foreach ($todo as $p) {
            $k = $p['vendor'] . ':' . $p['product'];
            $index = (int) ($state[$k]['start_index'] ?? 0);
            $count = $index > 0 ? (int) ($state[$k]['cve_count'] ?? 0) : 0;
            try {
                do {
                    if ($requests >= max(1, $budget)) {
                        break 2;
                    }
                    if ($requests > 0 && !defined('VULNWATCH_TESTING')) {
                        usleep($delay);
                    }
                    $requests++;
                    $url = NvdConnector::apiUrl() . '?' . http_build_query([
                        'virtualMatchString' => 'cpe:2.3:*:' . self::cpeEscape($p['vendor']) . ':' . self::cpeEscape($p['product']),
                        'startIndex' => $index, 'resultsPerPage' => 2000,
                    ]);
                    $resp = $client->get($url, $headers);
                    if ($resp['status'] !== 200) {
                        throw new \RuntimeException('HTTP ' . $resp['status']);
                    }
                    $data = json_decode($resp['body'], true, 64, JSON_THROW_ON_ERROR);
                    foreach ($data['vulnerabilities'] ?? [] as $v) {
                        NvdConnector::importVulnerability($v['cve'], 'nvd_product');
                        $done++;
                        $count++;
                    }
                    $page = (int) ($data['resultsPerPage'] ?? 0);
                    $total = (int) ($data['totalResults'] ?? 0);
                    $index += $page;
                    $more = $page > 0 && $index < $total;
                    // Avancement enregistré page par page : une interruption reprend là où elle s'est arrêtée
                    self::save($p, $more ? 'running' : 'ok', $more ? $index : 0, $count, null, !$more);
                } while ($more);
                $products++;
            } catch (\Throwable $e) {
                $errors++;
                self::save($p, 'error', $index, $count, mb_substr($e->getMessage(), 0, 500), true);
                Logger::log('NVD produit ' . $k . ' : ' . $e->getMessage());
            }
        }
        return ['ok' => $errors === 0, 'done' => $done, 'errors' => $errors,
            'message' => sprintf('%d produit(s) du parc interrogé(s), %d CVE importées, %d en attente', $products, $done, max(0, count($todo) - $products - $errors))];
    }

    private static function save(array $p, string $status, int $index, int $count, ?string $error, bool $finished): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $where = ['vendor' => $p['vendor'], 'product' => $p['product']];
        $fields = ['status' => $status, 'start_index' => $index, 'cve_count' => $count, 'error' => $error] + ($finished ? ['date_scan' => date('Y-m-d H:i:s')] : []);
        if ($DB->request(['COUNT' => 'c', 'FROM' => self::TABLE, 'WHERE' => $where])->current()['c'] > 0) {
            $DB->update(self::TABLE, $fields, $where);
        } else {
            $DB->insert(self::TABLE, $where + $fields);
        }
    }
}
