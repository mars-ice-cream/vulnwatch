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
        'kev_url'              => 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'kev_last_sync'        => '',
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

    /** @var array<string,string>|null */
    private static ?array $cache = null;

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
            self::$cache = \Config::getConfigurationValues(self::CONTEXT) + self::DEFAULTS;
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
        \Config::setConfigurationValues(self::CONTEXT, array_map('strval', $values));
        self::$cache = null;
    }

    public static function reset(): void
    {
        self::$cache = null;
    }
}
