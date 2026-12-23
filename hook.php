<?php

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Cron;
use GlpiPlugin\Vulnwatch\Profile as VulnwatchProfile;

function plugin_vulnwatch_install(): bool
{
    /** @var DBmysql $DB */
    global $DB;

    $migration = new Migration(PLUGIN_VULNWATCH_VERSION);
    $schema = require __DIR__ . '/install/schema.php';
    foreach ($schema as $table => $sql) {
        if (!$DB->tableExists($table)) {
            $DB->doQuery($sql);
        }
    }

    // Montée de version : colonnes ajoutées aux tables existantes
    plugin_vulnwatch_add_missing_fields();
    plugin_vulnwatch_migrate_tracks();
    $migration->executeMigration();

    Config::encryptLegacySecrets();
    Config::installDefaults();
    // Colonnes affichées par défaut dans les listes (préférences globales, modifiables par chacun)
    $defaults = [
        \GlpiPlugin\Vulnwatch\Feed::class   => [2, 3, 5, 6, 7, 80],
        \GlpiPlugin\Vulnwatch\Target::class => [3, 4, 5, 6, 80],
    ];
    foreach ($defaults as $itemtype => $nums) {
        foreach ($nums as $rank => $num) {
            $DB->updateOrInsert('glpi_displaypreferences', ['rank' => $rank + 1],
                ['itemtype' => $itemtype, 'num' => $num, 'users_id' => 0, 'interface' => 'central']);
        }
    }
    if (Config::get('official_feeds_seeded') !== '1') {
        \GlpiPlugin\Vulnwatch\Feed::installOfficialFeeds();
        Config::set(['official_feeds_seeded' => '1']);
    }
    VulnwatchProfile::installRights();
    \GlpiPlugin\Vulnwatch\Alert::installNotifications();
    Cron::registerTasks();

    return true;
}

/** @return list<array{0:string,1:string,2:string}> colonnes ajoutées depuis la 1.0.0 */
/**
 * Ajoute les colonnes manquantes (sans rien supprimer ni modifier). Appelée à l'installation et à la mise à jour,
 * et au chargement du plugin quand la liste des colonnes a changé sans changement de numéro de version
 * (paquet de pré-version réinstallé par-dessus le précédent).
 */
function plugin_vulnwatch_add_missing_fields(): void
{
    /** @var \DBmysql $DB */
    global $DB;
    foreach (plugin_vulnwatch_added_fields() as [$table, $field, $definition]) {
        if ($DB->tableExists($table) && !$DB->fieldExists($table, $field)) {
            $DB->doQuery('ALTER TABLE ' . $DB->quoteName($table) . ' ADD ' . $DB->quoteName($field) . ' ' . $definition);
            if ($field === 'kev_alerted') {
                $DB->update($table, ['kev_alerted' => 1], ['is_kev' => 1]);
            }
            if ($field === 'branch') {
                // 1.3.0 : relire les bulletins Microsoft pour récupérer les builds hotpatch
                $DB->update('glpi_plugin_vulnwatch_cves', ['msrc_status' => 'pending'], ['msrc_status' => 'ok']);
            }
        }
    }
    // 1.1.0 : l'analyse Windows ajoute os_key à la clé d'unicité des résultats
    $f = 'glpi_plugin_vulnwatch_findings';
    $idx = $DB->doQuery("SHOW INDEX FROM `$f` WHERE Key_name = 'unicity' AND Column_name = 'os_key'");
    if ($DB->fieldExists($f, 'os_key') && $idx instanceof \mysqli_result && $idx->num_rows === 0) {
        $DB->doQuery("ALTER TABLE `$f` DROP INDEX `unicity`, ADD UNIQUE KEY `unicity` (`plugin_vulnwatch_cves_id`, `softwareversions_id`, `os_key`)");
    }
}

/** Empreinte de la liste des colonnes ajoutées : change dès qu'une colonne est ajoutée au plugin. */
function plugin_vulnwatch_fields_fingerprint(): string
{
    return substr(md5(json_encode(plugin_vulnwatch_added_fields())), 0, 12);
}

function plugin_vulnwatch_added_fields(): array
{
    $c = 'glpi_plugin_vulnwatch_cves';
    return [
        [$c, 'epss_percentile', 'decimal(6,5) DEFAULT NULL'],
        [$c, 'epss_date', 'date DEFAULT NULL'],
        [$c, 'epss_fetched_at', 'timestamp NULL DEFAULT NULL'],
        [$c, 'cvss_source', 'varchar(32) DEFAULT NULL'],
        [$c, 'cve5_status', "varchar(16) NOT NULL DEFAULT 'pending'"],
        [$c, 'cve5_error', 'text'],
        [$c, 'cve5_fetched_at', 'timestamp NULL DEFAULT NULL'],
        [$c, 'distro_status', "varchar(16) NOT NULL DEFAULT 'pending'"],
        [$c, 'distro_error', 'text'],
        [$c, 'distro_fetched_at', 'timestamp NULL DEFAULT NULL'],
        // Les CVE déjà marquées KEV avant la mise à jour ne déclenchent pas d'alerte rétroactive
        [$c, 'kev_alerted', "tinyint NOT NULL DEFAULT '0'"],
        ['glpi_plugin_vulnwatch_findings', 'source', "varchar(32) NOT NULL DEFAULT 'nvd'"],
        ['glpi_plugin_vulnwatch_findings_items', 'plugin_vulnwatch_exceptions_id', "int unsigned NOT NULL DEFAULT '0'"],
        ['glpi_plugin_vulnwatch_findings_items', 'date_regression', 'timestamp NULL DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_findings_items', 'attest_kind', "varchar(16) NOT NULL DEFAULT ''"],
        ['glpi_plugin_vulnwatch_findings_items', 'attest_reason', 'text'],
        ['glpi_plugin_vulnwatch_findings_items', 'attest_users_id', "int unsigned NOT NULL DEFAULT '0'"],
        ['glpi_plugin_vulnwatch_findings_items', 'attest_date', 'timestamp NULL DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_findings_items', 'attest_version', 'varchar(255) DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_findings_items', 'attest_inventory_date', 'timestamp NULL DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_cves', 'kev_vendor', 'varchar(128) DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_cves', 'kev_product', 'varchar(128) DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_msrcfixes', 'branch', "varchar(16) NOT NULL DEFAULT 'standard'"],
        ['glpi_plugin_vulnwatch_findings_items', 'attest_validator_id', "int unsigned NOT NULL DEFAULT '0'"],
        ['glpi_plugin_vulnwatch_findings_items', 'attest_validation_date', 'timestamp NULL DEFAULT NULL'],
        [$c, 'msrc_status', "varchar(16) NOT NULL DEFAULT 'pending'"],
        [$c, 'msrc_error', 'text'],
        [$c, 'msrc_fetched_at', 'timestamp NULL DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_findings', 'os_key', "varchar(128) NOT NULL DEFAULT ''"],
        ['glpi_plugin_vulnwatch_findings', 'product_label', "varchar(255) NOT NULL DEFAULT ''"],
        // 1.4.0 : avis de l'assistant IA sur les associations (le statut reste une décision humaine)
        ['glpi_plugin_vulnwatch_mappings', 'ai_verdict', "varchar(16) NOT NULL DEFAULT ''"],
        ['glpi_plugin_vulnwatch_mappings', 'ai_reason', "varchar(1000) NOT NULL DEFAULT ''"],
        ['glpi_plugin_vulnwatch_mappings', 'ai_users_id', "int unsigned NOT NULL DEFAULT '0'"],
        ['glpi_plugin_vulnwatch_mappings', 'ai_client', "varchar(255) NOT NULL DEFAULT ''"],
        ['glpi_plugin_vulnwatch_mappings', 'ai_date', 'timestamp NULL DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_mappings', 'ai_op', "varchar(32) NOT NULL DEFAULT ''"],
        // 1.6.0 : une ligne de suivi par actif et par version de logiciel
        ['glpi_plugin_vulnwatch_findings_items', 'track_key', "varchar(48) NOT NULL DEFAULT ''"],
        ['glpi_plugin_vulnwatch_findings_items', 'softwareversions_id', "int unsigned NOT NULL DEFAULT '0'"],
        ['glpi_plugin_vulnwatch_findings_items', 'cve_list', 'mediumtext'],
        ['glpi_plugin_vulnwatch_findings_items', 'cve_count', "int unsigned NOT NULL DEFAULT '0'"],
        ['glpi_plugin_vulnwatch_findings_items', 'kev_count', "int unsigned NOT NULL DEFAULT '0'"],
        ['glpi_plugin_vulnwatch_findings_items', 'target_version', 'varchar(255) DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_findings_items', 'is_hint', "tinyint NOT NULL DEFAULT '0'"],
        ['glpi_plugin_vulnwatch_findings_items', 'other_campaigns', 'varchar(255) DEFAULT NULL'],
        ['glpi_plugin_vulnwatch_findings', 'os_status', 'varchar(255) DEFAULT NULL'],
    ];
}

function plugin_vulnwatch_uninstall(): bool
{
    /** @var DBmysql $DB */
    global $DB;

    $schema = require __DIR__ . '/install/schema.php';
    foreach (array_keys($schema) as $table) {
        $DB->doQuery('DROP TABLE IF EXISTS ' . $DB->quoteName($table));
    }
    Config::uninstall();
    \GlpiPlugin\Vulnwatch\Alert::uninstallNotifications();
    VulnwatchProfile::uninstallRights();
    CronTask::unregister('vulnwatch');
    $DB->delete('glpi_displaypreferences', ['itemtype' => [\GlpiPlugin\Vulnwatch\Feed::class, \GlpiPlugin\Vulnwatch\Target::class]]);

    return true;
}

/**
 * Nettoyage quand un actif est purgé dans GLPI.
 */
function plugin_vulnwatch_item_purge(CommonDBTM $item): void
{
    /** @var DBmysql $DB */
    global $DB;
    foreach (['glpi_plugin_vulnwatch_findings_items', 'glpi_plugin_vulnwatch_assetcontexts'] as $table) {
        $DB->delete($table, ['itemtype' => $item->getType(), 'items_id' => $item->getID()]);
    }
}

/** Ticket de campagne passé en « Résolu » : vérification par inventaire forcé (voir Verification). */
function plugin_vulnwatch_ticket_update(CommonDBTM $item): void
{
    if ($item instanceof Ticket) {
        \GlpiPlugin\Vulnwatch\Verification::onTicketUpdate($item);
    }
}

/**
 * 1.6.0 : passage d'une ligne par actif et par CVE à une ligne par actif et par version de logiciel.
 * Les lignes d'une même version sont fusionnées : on garde la plus utile (active, puis avec acceptation de
 * risque, campagne ou correction déclarée), les acceptations et alertes des autres lui sont reportées.
 * Les compteurs (CVE de tête, liste, version cible) sont recalculés par l'analyse suivante.
 */
function plugin_vulnwatch_migrate_tracks(): void
{
    /** @var DBmysql $DB */
    global $DB;
    $t = 'glpi_plugin_vulnwatch_findings_items';
    $old = $DB->doQuery("SHOW INDEX FROM `$t` WHERE Key_name = 'unicity'");
    if (!$DB->fieldExists($t, 'track_key') || !($old instanceof \mysqli_result) || $old->num_rows === 0) {
        return;
    }
    $DB->doQuery("UPDATE `$t` i INNER JOIN `glpi_plugin_vulnwatch_findings` f ON f.id = i.plugin_vulnwatch_findings_id
        SET i.track_key = IF(f.source = 'msrc', 'win', CONCAT('sv:', f.softwareversions_id)), i.softwareversions_id = f.softwareversions_id,
        i.cve_list = i.plugin_vulnwatch_cves_id, i.cve_count = 1");
    $DB->doQuery("DELETE i FROM `$t` i LEFT JOIN `glpi_plugin_vulnwatch_findings` f ON f.id = i.plugin_vulnwatch_findings_id WHERE f.id IS NULL");
    // Groupes en double, traités par paquets d'actifs
    $rank = static fn(array $r) => [in_array($r['state'], ['active', 'unverified'], true) ? 1 : 0, (int) $r['plugin_vulnwatch_exceptions_id'] > 0 ? 1 : 0,
        (int) $r['plugin_vulnwatch_campaigns_id'] > 0 ? 1 : 0, ($r['attest_kind'] ?? '') !== '' ? 1 : 0, (int) $r['id']];
    do {
        $groups = iterator_to_array($DB->request(['SELECT' => ['itemtype', 'items_id', 'track_key', new \Glpi\DBAL\QueryExpression('MIN(' . $DB->quoteName('id') . ') AS ' . $DB->quoteName('m'))],
            'FROM' => $t, 'GROUPBY' => ['itemtype', 'items_id', 'track_key'], 'HAVING' => [new \Glpi\DBAL\QueryExpression('COUNT(*) > 1')], 'ORDER' => 'm', 'LIMIT' => 2000]), false);
        foreach ($groups as $g) {
            $rows = iterator_to_array($DB->request(['FROM' => $t, 'WHERE' => ['itemtype' => $g['itemtype'], 'items_id' => $g['items_id'], 'track_key' => $g['track_key']]]), false);
            usort($rows, static fn($a, $b) => $rank($b) <=> $rank($a));
            $keep = array_shift($rows);
            $set = [];
            foreach ($rows as $r) {
                if ((int) $keep['plugin_vulnwatch_exceptions_id'] === 0 && (int) $r['plugin_vulnwatch_exceptions_id'] > 0) {
                    $set['plugin_vulnwatch_exceptions_id'] = $keep['plugin_vulnwatch_exceptions_id'] = (int) $r['plugin_vulnwatch_exceptions_id'];
                }
                if ((int) $keep['plugin_vulnwatch_campaigns_id'] === 0 && (int) $r['plugin_vulnwatch_campaigns_id'] > 0) {
                    $set['plugin_vulnwatch_campaigns_id'] = $keep['plugin_vulnwatch_campaigns_id'] = (int) $r['plugin_vulnwatch_campaigns_id'];
                } elseif ((int) $r['plugin_vulnwatch_campaigns_id'] > 0 && (int) $r['plugin_vulnwatch_campaigns_id'] !== (int) $keep['plugin_vulnwatch_campaigns_id']) {
                    // Autre campagne (autre ticket) : la ligne fusionnée en reste membre, sinon sa vérification la croirait corrigée
                    $others = array_filter(explode(',', (string) ($keep['other_campaigns'] ?? '')));
                    $others[] = (string) (int) $r['plugin_vulnwatch_campaigns_id'];
                    $set['other_campaigns'] = $keep['other_campaigns'] = implode(',', array_unique($others));
                }
            }
            // Les CVE des lignes fusionnées restent visibles (page de la CVE) jusqu'à la prochaine analyse
            $cves = array_values(array_unique(array_map(static fn($r) => (int) $r['plugin_vulnwatch_cves_id'], array_merge([$keep], $rows))));
            $set['cve_list'] = implode(',', $cves);
            $set['cve_count'] = count($cves);
            $ids = array_map(static fn($r) => (int) $r['id'], $rows);
            if ($set !== []) {
                $DB->update($t, $set, ['id' => $keep['id']]);
            }
            $DB->update('glpi_plugin_vulnwatch_exceptions', ['plugin_vulnwatch_findings_items_id' => $keep['id']], ['plugin_vulnwatch_findings_items_id' => $ids]);
            $DB->update('glpi_plugin_vulnwatch_alerts', ['plugin_vulnwatch_findings_items_id' => $keep['id']], ['plugin_vulnwatch_findings_items_id' => $ids]);
            $DB->delete($t, ['id' => $ids]);
        }
    } while (count($groups) === 2000);
    $DB->doQuery("ALTER TABLE `$t` DROP INDEX `unicity`, ADD UNIQUE KEY `track` (`itemtype`, `items_id`, `track_key`),
        ADD KEY `softwareversions_id` (`softwareversions_id`), ADD KEY `plugin_vulnwatch_findings_id` (`plugin_vulnwatch_findings_id`)");
}

