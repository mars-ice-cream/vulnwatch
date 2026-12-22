<?php

namespace GlpiPlugin\Vulnwatch\Source;

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Cve;
use GlpiPlugin\Vulnwatch\Http\SafeHttpClient;
use GlpiPlugin\Vulnwatch\Inventory;
use GlpiPlugin\Vulnwatch\Logger;
use GlpiPlugin\Vulnwatch\Matching\Distro;
use GlpiPlugin\Vulnwatch\Matching\VersionComparator;

/**
 * Avis des distributions Linux pour les CVE suivies :
 *  - Debian et Ubuntu : enregistrements OSV « DEBIAN-CVE-… » et « UBUNTU-CVE-… » (api.osv.dev) ;
 *  - Red Hat : Security Data API (affected_release / package_state).
 * Seules les distributions présentes dans l'inventaire sont interrogées, avec l'identifiant
 * CVE pour seul paramètre : aucun nom de paquet ni version du parc ne sort.
 */
final class DistroConnector implements SourceConnectorInterface
{
    public const TABLE = 'glpi_plugin_vulnwatch_distroadvisories';

    public function __construct(private ?SafeHttpClient $client = null)
    {
    }

    public function getKey(): string
    {
        return 'distro';
    }

    public function getLabel(): string
    {
        return __('Avis des distributions Linux (Debian, Ubuntu, Red Hat)', 'vulnwatch');
    }

    public function isEnabled(): bool
    {
        return Config::getBool('distro_enabled');
    }

    public function describeOutboundData(): string
    {
        return sprintf(__("GET %s/DEBIAN-CVE-AAAA-NNNN et /UBUNTU-CVE-AAAA-NNNN, GET %s/CVE-AAAA-NNNN.json (identifiant CVE uniquement), seulement pour les distributions présentes dans l'inventaire.", 'vulnwatch'), Config::get('osv_url'), Config::get('redhat_url'));
    }

    public function run(int $budget): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        if (!$this->isEnabled()) {
            return ['ok' => true, 'done' => 0, 'errors' => 0, 'message' => 'désactivé'];
        }
        $distros = array_keys(Inventory::linuxDistros());
        if ($distros === []) {
            return ['ok' => true, 'done' => 0, 'errors' => 0, 'message' => 'aucune distribution Debian, Ubuntu ou Red Hat dans l\'inventaire'];
        }
        $rows = $DB->request(['SELECT' => ['id', 'cve_id'], 'FROM' => Cve::TABLE,
            'WHERE' => ['OR' => [
                ['distro_status' => 'pending'],
                ['distro_status' => 'error', 'distro_fetched_at' => ['<', date('Y-m-d H:i:s', time() - 3600)]],
                ['distro_status' => 'ok', 'distro_fetched_at' => ['<', date('Y-m-d H:i:s', time() - 3 * 86400)]],
            ]],
            'ORDER' => ['distro_fetched_at ASC'], 'LIMIT' => max(1, $budget)]);
        $client = $this->client ?? new SafeHttpClient();
        $done = $errors = 0;
        foreach ($rows as $r) {
            $failed = [];
            foreach ($distros as $distro) {
                try {
                    $adv = $this->fetch($client, $distro, $r['cve_id']);
                    if ($adv !== null) {
                        self::store((int) $r['id'], $distro, $adv);
                    }
                } catch (\Throwable $e) {
                    $failed[] = $distro . ' : ' . $e->getMessage();
                    Logger::log('Avis ' . $distro . ' ' . $r['cve_id'] . ' : ' . $e->getMessage());
                }
            }
            // Un échec garde les avis déjà connus : rien ne passe à « non affecté » faute de données
            $DB->update(Cve::TABLE, ['distro_status' => $failed === [] ? 'ok' : 'error', 'distro_error' => $failed === [] ? null : mb_substr(implode(' ; ', $failed), 0, 1000),
                'distro_fetched_at' => date('Y-m-d H:i:s')], ['id' => $r['id']]);
            $failed === [] ? $done++ : $errors++;
        }
        return ['ok' => $errors === 0, 'done' => $done, 'errors' => $errors, 'message' => sprintf('%d CVE vérifiées (%s), %d erreur(s)', $done, implode(', ', $distros), $errors)];
    }

    /** @return list<array<string,mixed>>|null null si la source n'a pas d'enregistrement (404) */
    private function fetch(SafeHttpClient $client, string $distro, string $cveId): ?array
    {
        if ($distro === 'redhat') {
            $resp = $client->get(rtrim(Config::get('redhat_url'), '/') . '/' . rawurlencode($cveId) . '.json', ['Accept' => 'application/json']);
            if ($resp['status'] === 404) {
                return [];
            }
            if ($resp['status'] !== 200) {
                throw new \RuntimeException('HTTP ' . $resp['status']);
            }
            return self::parseRedHat(json_decode($resp['body'], true, 64, JSON_THROW_ON_ERROR));
        }
        $prefix = $distro === 'debian' ? 'DEBIAN-' : 'UBUNTU-';
        $resp = $client->get(rtrim(Config::get('osv_url'), '/') . '/' . $prefix . rawurlencode($cveId), ['Accept' => 'application/json']);
        if ($resp['status'] === 404) {
            return [];
        }
        if ($resp['status'] !== 200) {
            throw new \RuntimeException('HTTP ' . $resp['status']);
        }
        return self::parseOsv(json_decode($resp['body'], true, 64, JSON_THROW_ON_ERROR), $distro);
    }

    /** Remplace les avis d'une distribution pour une CVE. */
    public static function store(int $cvePk, string $distro, array $advisories): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $DB->delete(self::TABLE, ['plugin_vulnwatch_cves_id' => $cvePk, 'distro' => $distro]);
        $now = date('Y-m-d H:i:s');
        foreach ($advisories as $a) {
            $DB->insert(self::TABLE, ['plugin_vulnwatch_cves_id' => $cvePk, 'distro' => $distro, 'date_mod' => $now] + $a);
        }
    }

    /**
     * Enregistrement OSV Debian / Ubuntu → avis par (version de distribution, paquet source).
     * @return list<array<string,mixed>>
     */
    public static function parseOsv(array $osv, string $distro): array
    {
        $out = [];
        if (!empty($osv['withdrawn'])) {
            return []; // avis retiré (CVE rejetée ou doublon) : plus aucun paquet concerné
        }
        foreach ($osv['affected'] ?? [] as $a) {
            $eco = (string) ($a['package']['ecosystem'] ?? '');
            $name = strtolower((string) ($a['package']['name'] ?? ''));
            if ($name === '') {
                continue;
            }
            if ($distro === 'debian') {
                if (!preg_match('/^Debian:(\d+)$/', $eco, $m)) {
                    continue;
                }
            } elseif (!preg_match('/^Ubuntu:(\d{2}\.\d{2})(?::LTS)?$/', $eco, $m)) {
                continue; // Ubuntu Pro / FIPS : abonnements particuliers, non traités
            }
            $release = $m[1];
            $fixed = null;
            $introduced = false;
            foreach ($a['ranges'] ?? [] as $range) {
                if (($range['type'] ?? '') !== 'ECOSYSTEM') {
                    continue;
                }
                foreach ($range['events'] ?? [] as $ev) {
                    if (isset($ev['introduced'])) {
                        $introduced = true;
                    }
                    if (isset($ev['fixed']) && ($fixed === null || (VersionComparator::compare((string) $ev['fixed'], $fixed, 'dpkg') ?? 0) > 0)) {
                        $fixed = (string) $ev['fixed'];
                    }
                }
            }
            if (!$introduced && $fixed === null && empty($a['versions'])) {
                continue;
            }
            $binaries = [];
            foreach ($a['ecosystem_specific']['binaries'] ?? [] as $b) {
                if (!empty($b['binary_name'])) {
                    $binaries[] = strtolower((string) $b['binary_name']);
                }
            }
            $key = $release . '|' . $name;
            $row = [
                'release' => $release, 'package' => mb_substr($name, 0, 255),
                'binaries' => $binaries === [] ? null : json_encode(array_values(array_unique($binaries))),
                'status' => $fixed !== null ? 'fixed' : 'affected', 'fixed_version' => $fixed,
                'advisory' => mb_substr((string) ($osv['id'] ?? ''), 0, 128),
                'url' => 'https://osv.dev/vulnerability/' . rawurlencode((string) ($osv['id'] ?? '')),
            ];
            if (!isset($out[$key]) || ($fixed !== null && ($out[$key]['fixed_version'] === null || (VersionComparator::compare($fixed, $out[$key]['fixed_version'], 'dpkg') ?? 0) > 0))) {
                $out[$key] = $row;
            }
        }
        return array_values($out);
    }

    /**
     * Fiche CVE de la Security Data API Red Hat → avis par (version majeure de RHEL, paquet source).
     * @return list<array<string,mixed>>
     */
    public static function parseRedHat(array $data): array
    {
        $out = [];
        $release = static function (array $e): ?string {
            if (preg_match('/:enterprise_linux:(\d+)(?::|$)/', (string) ($e['cpe'] ?? ''), $m)) {
                return $m[1];
            }
            return preg_match('/^Red Hat Enterprise Linux (\d+)$/', trim((string) ($e['product_name'] ?? '')), $m) ? $m[1] : null;
        };
        foreach ($data['affected_release'] ?? [] as $e) {
            $rel = $release($e);
            if ($rel === null || empty($e['package']) || !preg_match('/^(.+?)-(?:(\d+):)?([^-]+-[^-]+)$/', (string) $e['package'], $m)) {
                continue;
            }
            $name = strtolower($m[1]);
            $fixed = ($m[2] !== '' && $m[2] !== '0' ? $m[2] . ':' : '') . $m[3];
            $key = $rel . '|' . $name;
            if (isset($out[$key]) && $out[$key]['status'] === 'fixed' && (Distro::compare($fixed, (string) $out[$key]['fixed_version'], 'redhat') ?? 0) <= 0) {
                continue; // garder la version corrigée la plus haute du flux principal
            }
            $out[$key] = ['release' => $rel, 'package' => mb_substr($name, 0, 255), 'binaries' => null, 'status' => 'fixed', 'fixed_version' => $fixed,
                'advisory' => mb_substr((string) ($e['advisory'] ?? ''), 0, 128),
                'url' => 'https://access.redhat.com/security/cve/' . rawurlencode((string) ($data['name'] ?? ''))];
        }
        foreach ($data['package_state'] ?? [] as $e) {
            $rel = $release($e);
            $name = strtolower(trim((string) ($e['package_name'] ?? '')));
            if ($rel === null || $name === '' || str_contains($name, '/')) {
                continue; // images de conteneurs : hors inventaire
            }
            $state = match (strtolower(trim((string) ($e['fix_state'] ?? '')))) {
                'not affected' => 'not_affected',
                'will not fix' => 'wont_fix',
                'affected', 'fix deferred', 'under investigation', 'new' => 'affected',
                default => null, // « Out of support scope » : pas d'avis exploitable
            };
            $key = $rel . '|' . $name;
            if ($state === null || isset($out[$key])) {
                continue; // un correctif livré l'emporte sur un état
            }
            $out[$key] = ['release' => $rel, 'package' => mb_substr($name, 0, 255), 'binaries' => null, 'status' => $state, 'fixed_version' => null,
                'advisory' => null, 'url' => 'https://access.redhat.com/security/cve/' . rawurlencode((string) ($data['name'] ?? ''))];
        }
        return array_values($out);
    }
}
