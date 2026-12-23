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

    // Montée de version 1.0.0 → 1.1.0 : colonnes ajoutées aux tables existantes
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
