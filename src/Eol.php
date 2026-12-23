<?php

namespace GlpiPlugin\Vulnwatch;

use GlpiPlugin\Vulnwatch\Matching\Normalizer;
use GlpiPlugin\Vulnwatch\Matching\WindowsBuild;

/**
 * Fin de vie (support éditeur terminé) d'après endoflife.date.
 *
 * Une version dont la branche n'est plus maintenue ne reçoit plus de correctifs : c'est un risque même
 * sans CVE connue (Windows 10, Java 8, PHP 7.4…). VulnWatch télécharge les cycles de vie d'une liste
 * FIGÉE de produits (la même pour tous, indépendante du parc) puis compare localement :
 *  - logiciels : produit reconnu (association automatique ou validée) → branche par préfixe de version ;
 *  - Windows : build de base (22631, 26100…) + édition (Entreprise/Éducation ou autre) → version Windows.
 * Aucune donnée du parc ne sort. Résultat recalculé à chaque analyse dans glpi_plugin_vulnwatch_eolitems.
 */
final class Eol
{
    public const PRODUCTS = 'glpi_plugin_vulnwatch_eolproducts';
    public const ITEMS = 'glpi_plugin_vulnwatch_eolitems';

    /** Produit CPE (dictionnaire) → produit endoflife.date. Liste figée : c'est elle qui est interrogée. */
    public const CPE_TO_SLUG = [
        'mozilla:firefox' => 'firefox', 'mozilla:firefox_esr' => 'firefox', 'mozilla:thunderbird' => 'thunderbird',
        'php:php' => 'php', 'python:python' => 'python', 'nodejs:node.js' => 'nodejs',
        'postgresql:postgresql' => 'postgresql', 'oracle:mysql' => 'mysql', 'mariadb:mariadb' => 'mariadb',
        'apache:tomcat' => 'tomcat', 'apache:http_server' => 'apache-http-server', 'openssl:openssl' => 'openssl',
        'f5:nginx' => 'nginx', 'microsoft:.net' => 'dotnet', 'microsoft:asp.net_core' => 'dotnet', 'microsoft:powershell' => 'powershell',
        'oracle:jre' => 'oracle-jdk', 'libreoffice:libreoffice' => 'libreoffice', 'oracle:vm_virtualbox' => 'virtualbox',
        'git-scm:git' => 'git', 'veeam:veeam_backup_&_replication' => 'veeam-backup-and-replication',
        'vmware:workstation' => 'vmware-workstation', 'teamviewer:teamviewer' => 'teamviewer',
    ];
    public const OS_SLUGS = ['windows', 'windows-server'];

    /** @return list<string> produits endoflife.date interrogés (liste figée) */
    public static function slugs(): array
    {
        return array_values(array_unique(array_merge(array_values(self::CPE_TO_SLUG), self::OS_SLUGS)));
    }

    /**
     * Garde ce qui sert d'une réponse endoflife.date v1 ({ "result": { "name", "label", "releases": [...] } }).
     * @return array{label:string, releases:list<array<string,mixed>>}|null
     */
    public static function parseProduct(string $json): ?array
    {
        $raw = json_decode($json, true, 64);
        $p = is_array($raw) ? ($raw['result'] ?? $raw) : null;
        if (!is_array($p) || !is_array($p['releases'] ?? null)) {
            return null;
        }
        $date = static fn($v) => is_string($v) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $v) ? $v : null;
        $releases = [];
        foreach ($p['releases'] as $r) {
            if (!is_array($r) || !is_scalar($r['name'] ?? null) || !preg_match('/^[A-Za-z0-9._\-]{1,40}$/', (string) $r['name'])) {
                continue;
            }
            $latest = is_array($r['latest'] ?? null) ? ($r['latest']['name'] ?? null) : null;
            $releases[] = [
                'name' => (string) $r['name'],
                'label' => mb_substr(trim(preg_replace('/[\x00-\x1F]/u', '', (string) ($r['label'] ?? $r['name']))), 0, 80),
                'is_eol' => (bool) ($r['isEol'] ?? false),
                'eol_from' => $date($r['eolFrom'] ?? null),
                'is_lts' => (bool) ($r['isLts'] ?? false),
                'latest' => is_scalar($latest) ? mb_substr((string) $latest, 0, 60) : null,
            ];
        }
        return $releases === [] ? null : ['label' => mb_substr((string) ($p['label'] ?? $p['name'] ?? ''), 0, 120), 'releases' => $releases];
    }

    /** Branche d'une version : nom de branche le plus long qui en est un préfixe aux points près (« 8.2 » pour 8.2.27). */
    public static function releaseFor(array $releases, string $version): ?array
    {
        $v = strtolower(trim($version));
        if (!preg_match('/^\d/', $v)) {
            return null;
        }
        $best = null;
        foreach ($releases as $r) {
            $n = strtolower($r['name']);
            if (($v === $n || str_starts_with($v, $n . '.')) && ($best === null || strlen($n) > strlen($best['name']))) {
                $best = $r;
            }
        }
        return $best;
    }

    /**
     * Version de Windows : même build de base que le « latest » de la branche, et pour le poste de travail,
     * variante d'édition (-e Entreprise/Éducation, -w Famille/Pro ; LTSC si le nom le dit).
     */
    public static function windowsRelease(array $releases, string $family, string $base, string $osName): ?array
    {
        $enterprise = (bool) preg_match('/entreprise|enterprise|éducation|education|iot/i', $osName);
        $ltsc = (bool) preg_match('/ltsc|ltsb/i', $osName);
        $iot = (bool) preg_match('/iot/i', $osName);
        $candidates = [];
        foreach ($releases as $r) {
            if (!preg_match('/^\d+\.\d+\.(\d{4,5})/', (string) $r['latest'], $m) || $m[1] !== $base) {
                continue;
            }
            if ($family === 'client') {
                $n = strtolower($r['name']);
                if (str_contains($n, 'lts') !== $ltsc) {
                    continue;
                }
                // LTSC Entreprise (-e-lts) et LTSC IoT (-iot-lts) partagent le build mais pas la date de fin
                if ($ltsc && str_contains($n, 'iot') !== $iot) {
                    continue;
                }
                if (!$ltsc && preg_match('/-(e|w)$/', $n, $mm) && ($mm[1] === 'e') !== $enterprise) {
                    continue;
                }
            }
            $candidates[] = $r;
        }
        return $candidates[0] ?? null;
    }

    /** Recalcule les actifs en fin de vie (ou proches). @return array{software:int, os:int} */
    public static function analyze(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $products = [];
        foreach ($DB->request(['FROM' => self::PRODUCTS, 'WHERE' => ['status' => 'ok']]) as $p) {
            $products[$p['slug']] = ['label' => $p['label'], 'releases' => json_decode((string) $p['releases'], true) ?: []];
        }
        $DB->delete(self::ITEMS, ['id' => ['>', 0]]);
        $out = ['software' => 0, 'os' => 0];
        if ($products === []) {
            return $out;
        }
        $now = date('Y-m-d H:i:s');
        $rows = [];

        // Logiciels : association automatique ou validée → produit endoflife.date
        $maps = [];
        foreach ($DB->request(['SELECT' => ['name_norm', 'manufacturer_norm', 'vendor', 'product'], 'FROM' => 'glpi_plugin_vulnwatch_mappings',
            'WHERE' => ['status' => ['auto', 'validated']]]) as $m) {
            $slug = self::CPE_TO_SLUG[strtolower($m['vendor'] . ':' . $m['product'])] ?? null;
            if ($slug !== null && isset($products[$slug])) {
                $maps[$m['name_norm'] . '|' . $m['manufacturer_norm']] = $slug;
            }
        }
        $versions = [];
        $known = []; // toutes les versions des produits suivis, pour écarter une ancienne installation restée à côté d'une plus récente
        foreach (Inventory::installedSoftwareVersions() as $sv) {
            $slug = $maps[Normalizer::softwareName($sv['name']) . '|' . Normalizer::manufacturer($sv['manufacturer'])] ?? null;
            if ($slug === null) {
                continue;
            }
            $known[(int) $sv['softwareversions_id']] = ['name' => (string) $sv['name'], 'manufacturer' => (string) $sv['manufacturer'], 'version' => (string) $sv['version']];
            $rel = self::releaseFor($products[$slug]['releases'], $sv['version']);
            if ($rel !== null && self::relevant($rel)) {
                $versions[$sv['softwareversions_id']] = [$slug, $rel, $sv];
            }
        }
        if ($versions !== []) {
            [$links] = Inventory::dropSuperseded(Inventory::linksForVersions(array_keys($known)), $known);
            [$links] = Inventory::dropRedundant($links, $known);
            foreach ($links as $l) {
                if (!isset($versions[$l['softwareversions_id']])) {
                    continue; // version encore maintenue
                }
                [$slug, $rel, $sv] = $versions[$l['softwareversions_id']];
                $rows[] = self::row($l['itemtype'], (int) $l['items_id'], (int) $l['entities_id'], 'software', $products[$slug]['label'] ?: $slug, $sv['name'], $sv['version'], $rel, $now, (int) $sv['softwareversions_id']);
                $out['software']++;
            }
        }

        // Windows
        foreach (Inventory::windowsAssets() as $a) {
            $w = WindowsBuild::fromInventory($a['os'], $a['kernel'], $a['servicepack'], $a['arch'], $a['osversion']);
            if ($w === null) {
                continue;
            }
            $slug = $w['family'] === 'server' ? 'windows-server' : 'windows';
            if (!isset($products[$slug])) {
                continue;
            }
            $rel = self::windowsRelease($products[$slug]['releases'], $w['family'], $w['base'], (string) $a['os']);
            if ($rel !== null && self::relevant($rel)) {
                $rows[] = self::row($a['itemtype'], (int) $a['items_id'], (int) $a['entities_id'], 'os', $products[$slug]['label'] ?: $slug, (string) $a['os'],
                    trim((string) $a['osversion'] . ' (' . $w['base'] . ')'), $rel, $now, 0);
                $out['os']++;
            }
        }
        foreach (array_chunk($rows, 500) as $chunk) {
            foreach ($chunk as $r) {
                $DB->insert(self::ITEMS, $r);
            }
        }
        return $out;
    }

    /** En fin de vie, ou dans les 180 jours. */
    private static function relevant(array $rel): bool
    {
        return $rel['is_eol'] || ($rel['eol_from'] !== null && strtotime($rel['eol_from']) <= strtotime('+180 days'));
    }

    private static function row(string $itemtype, int $id, int $entity, string $kind, string $product, string $name, string $version, array $rel, string $now, int $svid): array
    {
        return [
            'itemtype' => $itemtype, 'items_id' => $id, 'entities_id' => $entity, 'kind' => $kind, 'softwareversions_id' => $svid,
            'product' => mb_substr($product, 0, 120), 'software' => mb_substr($name, 0, 255), 'version' => mb_substr($version, 0, 128),
            'release_name' => $rel['name'], 'release_label' => $rel['label'], 'is_eol' => $rel['is_eol'] || ($rel['eol_from'] !== null && $rel['eol_from'] <= date('Y-m-d')) ? 1 : 0,
            'eol_date' => $rel['eol_from'], 'latest' => $rel['latest'], 'date_eval' => $now,
        ];
    }

    /** Synthèse par produit et branche, dans le périmètre de l'utilisateur. @return list<array<string,mixed>> */
    public static function summary(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        return iterator_to_array($DB->request([
            'SELECT' => ['kind', 'product', 'release_name', 'release_label', 'is_eol', 'eol_date', 'latest',
                new \Glpi\DBAL\QueryExpression('COUNT(DISTINCT ' . $DB->quoteName('itemtype') . ', ' . $DB->quoteName('items_id') . ') AS ' . $DB->quoteName('assets'))],
            'FROM' => self::ITEMS . ' AS i',
            'WHERE' => [Ui::entityCriteria('i')],
            'GROUPBY' => ['kind', 'product', 'release_name', 'release_label', 'is_eol', 'eol_date', 'latest'],
            'ORDER' => ['is_eol DESC', 'eol_date ASC'],
        ]), false);
    }

    /** Nombre d'actifs distincts avec au moins un élément en fin de vie (périmètre de l'utilisateur). */
    public static function eolAssetCount(): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        return (int) $DB->request(['SELECT' => [new \Glpi\DBAL\QueryExpression('COUNT(DISTINCT ' . $DB->quoteName('itemtype') . ', ' . $DB->quoteName('items_id') . ') AS ' . $DB->quoteName('c'))],
            'FROM' => self::ITEMS . ' AS i', 'WHERE' => ['i.is_eol' => 1, Ui::entityCriteria('i')]])->current()['c'];
    }

    /** @return list<array<string,mixed>> */
    public static function forAsset(string $itemtype, int $id): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        return iterator_to_array($DB->request(['FROM' => self::ITEMS, 'WHERE' => ['itemtype' => $itemtype, 'items_id' => $id], 'ORDER' => ['is_eol DESC', 'eol_date']]), false);
    }
}
