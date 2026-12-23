<?php

namespace GlpiPlugin\Vulnwatch;

/**
 * Paramètres globaux, stockés dans glpi_configs (contexte plugin:vulnwatch).
 */
final class Config
{
    public const CONTEXT = 'plugin:vulnwatch';

    public const DEFAULTS = [
        // Sources
        'nvd_enabled'          => '1',
        'nvd_api_key'          => '',
        'nvd_url'              => 'https://services.nvd.nist.gov/rest/json/cves/2.0',
        // referenced = uniquement les CVE citées par les flux/ajoutées ; incremental = toutes les CVE modifiées
        'nvd_mode'             => 'referenced',
        'nvd_batch_size'       => '20',
        'nvd_last_sync'        => '',
        // Curseur de reprise du mode incrémental (fenêtre en cours, page suivante)
        'nvd_incr_window_end'  => '',
        'nvd_incr_index'       => '0',
        'kev_enabled'          => '1',
        'kev_track_all'        => '0',
        'eol_enabled'          => '1',
        'eol_url'              => 'https://endoflife.date/api/v1/products',
        'nvd_product_scan'     => '0',  // option : toutes les CVE des produits reconnus dans le parc (envoie éditeur:produit à la NVD)
        'nvd_product_refresh_days' => '7',
        'nvd_product_source'   => 'dictionary', // dictionary : catalogue figé du plugin (ne révèle rien du parc) | inventory : produits reconnus dans le parc
        'kev_url'              => 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'kev_last_sync'        => '',
        'analyze_last_run'     => '',   // date de la dernière analyse (affichée « évalué le »)
        'run_request_collect'  => '',   // demande manuelle (bouton), prise par vulnwatchVerify
        'run_request_analyze'  => '',
        'run_request_maintenance' => '',
        'schema_fields'        => '',      // empreinte des colonnes ajoutées (complétées d'elles-mêmes au chargement)
        'latest_version_only'  => '1',     // même logiciel en plusieurs versions sur un poste : ne suivre que la plus récente
        'kev_name_hints'       => 'show',  // indices par le nom (CISA KEV sans versions) : show = affichés à part, en P4 ; hide = non produits
        'proposed_mappings_alert' => '0',   // une association seulement « proposée » produit-elle des alertes « à vérifier » ?
        'exclude_stale_days'      => '0',   // actifs sans inventaire par agent depuis N jours exclus de l'analyse (0 = jamais)
        'exclude_states'          => '',    // statuts GLPI exclus (ids séparés par des virgules : archivé, rebut, stock…)
        // Entretien de la base (action vulnwatchMaintenance, chaque semaine la nuit)
        'retention_history_months'   => '13',  // historique clos des actifs (corrigé, désinstallé…) ; 13 mois = statistiques sur 12 mois justes
        'retention_alerts_months'    => '6',   // alertes déjà envoyées, rattachement plus actif
        'retention_bulletins_months' => '12',  // bulletins de veille traités
        'retention_logs_months'      => '36',  // journal des décisions
        'maintenance_optimize'       => '1',   // reconstruire les tables pour rendre la place disque
        'maintenance_last_run'       => '',
        'maintenance_last_stats'     => '',
        'kev_last_error'       => '',
        // EPSS (FIRST) : probabilité d'exploitation à 30 jours, par lot de 100 CVE (identifiants seulement)
        'epss_enabled'         => '1',
        'epss_url'             => 'https://api.first.org/data/v1/epss',
        'epss_last_error'      => '',
        // Enregistrements CVE 5 (CVE.org) : données du CNA et de la CISA (Vulnrichment), quand la NVD n'a pas de CPE
        'cve5_enabled'         => '1',
        'cve5_url'             => 'https://cveawg.mitre.org/api/cve',
        // Avis des distributions Linux (identifiant CVE seulement)
        'distro_enabled'       => '1',
        'osv_url'              => 'https://api.osv.dev/v1/vulns',
        'redhat_url'           => 'https://access.redhat.com/hydra/rest/securitydata/cve',
        'alerts_initialized' => '0',
        'secrets_encrypted'    => '1',
        'verify_enabled'       => '1',
        'verify_timeout'       => '120',  // minutes d'attente des inventaires après « Résolu »
        'verify_agent_ports'   => '62354', // ports d'agent que VulnWatch accepte d'appeler
        'verify_agent_networks' => "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16", // réseaux où peuvent se trouver les agents
        'attest_require_validation' => '1', // une correction déclarée ne compte qu'une fois validée par une autre personne
        'attest_max_days'      => '90',   // durée de vie maximale d'une correction déclarée
        'msrc_enabled'         => '1',
        'msrc_url'             => 'https://msrc.microsoft.com/csaf/advisories',
        // Flux officiels déjà proposés à l'installation
        'official_feeds_seeded' => '0',
        // Analyse
        'stale_days'           => '30',
        // Sécurité des récupérations HTTP
        'http_timeout'         => '20',
        'http_max_bytes'       => '5242880',
        'http_allowed_ports'   => '80,443',
        // Hôtes internes explicitement autorisés (un par ligne : nom d'hôte ou CIDR)
        'http_internal_allowlist' => '',
        'http_proxy'           => '',
    ];

    /** Réglages chiffrés par GLPI (clé GLPIKey) : jamais stockés ni affichés en clair. */
    public const SECRETS = ['nvd_api_key', 'http_proxy'];

    /** @var array<string,string>|null */
    private static ?array $cache = null;

    /** Déclare les secrets à GLPI (chiffrement à l'écriture, rotation de clé par glpi:security:change_key). */
    public static function declareSecrets(): void
    {
        global $PLUGIN_HOOKS;
        $PLUGIN_HOOKS[\Glpi\Plugin\Hooks::SECURED_CONFIGS]['vulnwatch'] = self::SECRETS;
    }

    /**
     * Migration : chiffre les secrets enregistrés en clair par les versions ≤ 1.1.0.
     * Écrit directement en base, car le hook n'est pas toujours chargé pendant l'installation.
     */
    public static function encryptLegacySecrets(): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $raw = \Config::getConfigurationValues(self::CONTEXT);
        if (($raw['secrets_encrypted'] ?? '') === '1') {
            return;
        }
        $key = new \GLPIKey();
        foreach (self::SECRETS as $name) {
            if (($raw[$name] ?? '') !== '') {
                $DB->update('glpi_configs', ['value' => $key->encrypt($raw[$name])], ['context' => self::CONTEXT, 'name' => $name]);
            }
        }
        self::declareSecrets();
        \Config::setConfigurationValues(self::CONTEXT, ['secrets_encrypted' => '1']);
        self::$cache = null;
    }

    public static function installDefaults(): void
    {
        $current = \Config::getConfigurationValues(self::CONTEXT);
        $missing = array_diff_key(self::DEFAULTS, $current);
        if ($missing !== []) {
            \Config::setConfigurationValues(self::CONTEXT, $missing);
        }
        self::$cache = null;
    }

    public static function uninstall(): void
    {
        \Config::deleteConfigurationValues(self::CONTEXT, array_keys(self::DEFAULTS));
        self::$cache = null;
    }

    public static function get(string $key): string
    {
        if (self::$cache === null) {
            $values = \Config::getConfigurationValues(self::CONTEXT);
            if (($values['secrets_encrypted'] ?? '') === '1') {
                $glpiKey = new \GLPIKey();
                foreach (self::SECRETS as $name) {
                    if (($values[$name] ?? '') !== '') {
                        $values[$name] = (string) $glpiKey->decrypt($values[$name]);
                    }
                }
            }
            self::$cache = $values + self::DEFAULTS;
        }
        return (string) (self::$cache[$key] ?? self::DEFAULTS[$key] ?? '');
    }

    public static function getInt(string $key): int
    {
        return (int) self::get($key);
    }

    public static function getBool(string $key): bool
    {
        return self::get($key) === '1';
    }

    /** @param array<string,string|int> $values */
    public static function set(array $values): void
    {
        $values = array_intersect_key($values, self::DEFAULTS);
        self::declareSecrets(); // GLPI chiffre alors nvd_api_key et http_proxy
        \Config::setConfigurationValues(self::CONTEXT, array_map('strval', $values));
        self::$cache = null;
    }

    public static function reset(): void
    {
        self::$cache = null;
    }
}
