<?php

namespace GlpiPlugin\Vulnwatch;

use GlpiPlugin\Vulnwatch\Matching\Dictionary;
use GlpiPlugin\Vulnwatch\Matching\Normalizer;
use Session;

/**
 * Partage des associations entre instances GLPI : export JSON des décisions
 * (validées, rejetées, saisies à la main) et import avec priorité aux décisions locales.
 * Les associations ne contiennent que des noms de logiciels et des produits CPE :
 * ni machine, ni entité, ni utilisateur.
 */
final class MappingExchange
{
    public const FORMAT = 'vulnwatch-mappings';
    public const MAX_BYTES = 2_097_152;
    private const T = 'glpi_plugin_vulnwatch_mappings';
    private const CPE_RX = '/^[a-z0-9_\-.\\\\+&!~\/]{1,128}$/';

    /** @param list<string> $statuses @return array<string,mixed> */
    public static function export(array $statuses = ['validated', 'rejected']): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $rows = [];
        foreach ($DB->request(['FROM' => self::T, 'WHERE' => ['status' => $statuses], 'ORDER' => ['name_norm', 'vendor', 'product']]) as $m) {
            $rows[] = [
                'name_norm' => $m['name_norm'], 'manufacturer_norm' => $m['manufacturer_norm'],
                'sample_name' => $m['sample_name'], 'sample_manufacturer' => $m['sample_manufacturer'],
                'vendor' => $m['vendor'], 'product' => $m['product'], 'status' => $m['status'],
                'comment' => (string) ($m['comment'] ?? ''), 'date_decision' => $m['date_decision'],
            ];
        }
        return ['format' => self::FORMAT, 'version' => 1, 'plugin_version' => defined('PLUGIN_VULNWATCH_VERSION') ? PLUGIN_VULNWATCH_VERSION : '',
            'exported_at' => date('c'), 'count' => count($rows), 'mappings' => $rows];
    }

    /**
     * @return array{added:int, updated:int, kept_local:int, unchanged:int, invalid:int, error:?string}
     */
    public static function import(string $json, bool $overwrite = false, string $source = 'fichier'): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $res = ['added' => 0, 'updated' => 0, 'kept_local' => 0, 'unchanged' => 0, 'invalid' => 0, 'error' => null];
        if (strlen($json) > self::MAX_BYTES) {
            return ['error' => 'Fichier trop volumineux (2 Mo au plus).'] + $res;
        }
        try {
            $data = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return ['error' => 'Fichier JSON illisible.'] + $res;
        }
        if (!is_array($data) || ($data['format'] ?? '') !== self::FORMAT || !is_array($data['mappings'] ?? null)) {
            return ['error' => 'Ce fichier n\'est pas un export d\'associations VulnWatch.'] + $res;
        }
        $now = date('Y-m-d H:i:s');
        $user = (int) Session::getLoginUserID();
        foreach ($data['mappings'] as $m) {
            if (!is_array($m)) {
                $res['invalid']++;
                continue;
            }
            // Recalcul local de la normalisation : ne jamais faire confiance aux clés reçues
            $name = Normalizer::softwareName((string) ($m['sample_name'] ?? $m['name_norm'] ?? ''));
            if ($name === '') {
                $name = Normalizer::softwareName((string) ($m['name_norm'] ?? ''));
            }
            $manuf = Normalizer::manufacturer((string) ($m['sample_manufacturer'] ?? $m['manufacturer_norm'] ?? ''));
            $vendor = strtolower(trim((string) ($m['vendor'] ?? '')));
            $product = strtolower(trim((string) ($m['product'] ?? '')));
            $status = (string) ($m['status'] ?? '');
            if ($name === '' || !preg_match(self::CPE_RX, $vendor) || !preg_match(self::CPE_RX, $product) || !in_array($status, ['validated', 'rejected'], true)) {
                $res['invalid']++;
                continue;
            }
            $key = ['name_norm' => mb_substr($name, 0, 255), 'manufacturer_norm' => mb_substr($manuf, 0, 255), 'vendor' => $vendor, 'product' => $product];
            $row = $DB->request(['FROM' => self::T, 'WHERE' => $key])->current();
            $fields = ['status' => $status, 'confidence' => $status === 'validated' ? 100 : 0, 'users_id' => $user, 'date_decision' => $now, 'date_mod' => $now,
                'reason' => mb_substr('Importé (' . $source . ')', 0, 512),
                'comment' => mb_substr(trim('Import ' . $source . (empty($m['comment']) ? '' : ' — ' . $m['comment'])), 0, 1000)];
            if ($row === null) {
                $DB->insert(self::T, $key + $fields + ['sample_name' => mb_substr((string) ($m['sample_name'] ?? $name), 0, 255),
                    'sample_manufacturer' => mb_substr((string) ($m['sample_manufacturer'] ?? ''), 0, 255), 'date_creation' => $now]);
                $res['added']++;
            } elseif ($row['status'] === $status) {
                $res['unchanged']++;
            } elseif (in_array($row['status'], ['validated', 'rejected'], true) && !$overwrite) {
                $res['kept_local']++; // une décision locale l'emporte sauf demande explicite
            } else {
                $DB->update(self::T, $fields, ['id' => $row['id']]);
                $res['updated']++;
            }
        }
        Logger::decision('mapping_import', 'mapping', 0, $res + ['source' => $source, 'overwrite' => $overwrite]);
        return $res;
    }

    /**
     * Logiciels installés sans association ni classement « sans données », du plus répandu au moins répandu.
     * @return list<array{name:string, manufacturer:string, name_norm:string, assets:int}>
     */
    public static function unmapped(int $limit = 300): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $mapped = [];
        foreach ($DB->request(['SELECT' => ['name_norm', 'manufacturer_norm'], 'FROM' => self::T]) as $m) {
            $mapped[$m['name_norm'] . '|' . $m['manufacturer_norm']] = true;
        }
        $out = [];
        foreach ($DB->request([
            'SELECT' => ['glpi_softwares.name', 'glpi_manufacturers.name AS manufacturer', new \Glpi\DBAL\QueryExpression('COUNT(DISTINCT ' . $DB->quoteName('glpi_items_softwareversions.items_id') . ') AS ' . $DB->quoteName('assets')),
                new \Glpi\DBAL\QueryExpression('GROUP_CONCAT(DISTINCT ' . $DB->quoteName('glpi_softwareversions.name') . " SEPARATOR '\\n') AS " . $DB->quoteName('versions'))],
            'FROM' => 'glpi_items_softwareversions',
            'INNER JOIN' => [
                'glpi_softwareversions' => ['ON' => ['glpi_items_softwareversions' => 'softwareversions_id', 'glpi_softwareversions' => 'id']],
                'glpi_softwares' => ['ON' => ['glpi_softwareversions' => 'softwares_id', 'glpi_softwares' => 'id']],
            ],
            'LEFT JOIN' => ['glpi_manufacturers' => ['ON' => ['glpi_softwares' => 'manufacturers_id', 'glpi_manufacturers' => 'id']]],
            'WHERE' => Inventory::activeLinkCriteria() + [Ui::entityCriteria('glpi_items_softwareversions')],
            'GROUPBY' => ['glpi_softwares.name', 'glpi_manufacturers.name'],
        ]) as $r) {
            $n = Normalizer::softwareName((string) $r['name']);
            $k = $n . '|' . Normalizer::manufacturer((string) $r['manufacturer']);
            if ($n === '' || isset($mapped[$k]) || Dictionary::knownWithoutData($n) !== null) {
                continue;
            }
            $out[$k] ??= ['name' => (string) $r['name'], 'manufacturer' => (string) $r['manufacturer'], 'name_norm' => $n, 'assets' => 0, 'versions' => []];
            $out[$k]['assets'] += (int) $r['assets'];
            foreach (explode("\n", (string) ($r['versions'] ?? '')) as $v) {
                if (($v = trim($v)) !== '' && count($out[$k]['versions']) < 20) {
                    $out[$k]['versions'][$v] = $v;
                }
            }
        }
        $out = array_values(array_map(static function (array $u): array {
            $u['versions'] = array_values($u['versions']);
            usort($u['versions'], 'version_compare');
            return $u;
        }, $out));
        usort($out, static fn($a, $b) => [$b['assets'], $a['name']] <=> [$a['assets'], $b['name']]);
        return array_slice($out, 0, $limit);
    }
}
