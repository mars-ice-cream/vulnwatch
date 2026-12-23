<?php

namespace GlpiPlugin\Vulnwatch\Matching;

/**
 * Distributions Linux : reconnaissance depuis l'OS inventorié, et verdict d'un avis de
 * distribution sur un paquet installé. L'avis indique la version de PAQUET qui corrige la
 * faille pour une version précise de la distribution : il tient compte des rétroportages,
 * contrairement aux plages de versions amont de la NVD.
 */
final class Distro
{
    public const LABELS = ['debian' => 'Debian', 'ubuntu' => 'Ubuntu', 'redhat' => 'Red Hat Enterprise Linux'];

    /**
     * @return array{distro:string, release:string, derivative:?string}|null
     */
    public static function detect(?string $osName, ?string $osVersion): ?array
    {
        $n = strtolower(trim((string) $osName));
        $v = strtolower(trim((string) $osVersion));
        $hay = $n . ' ' . $v;
        if (str_contains($n, 'ubuntu')) {
            return preg_match('/\b(\d{2}\.\d{2})\b/', $hay, $m) ? ['distro' => 'ubuntu', 'release' => $m[1], 'derivative' => null] : null;
        }
        if (str_contains($n, 'debian')) {
            return preg_match('/\b(\d{1,2})(?:\.\d+)?\b/', $v !== '' ? $v : $n, $m) ? ['distro' => 'debian', 'release' => $m[1], 'derivative' => null] : null;
        }
        if (str_contains($n, 'red hat') || preg_match('/\brhel\b/', $n)) {
            return preg_match('/\b(\d{1,2})(?:\.\d+)?\b/', $v !== '' ? $v : $n, $m) ? ['distro' => 'redhat', 'release' => $m[1], 'derivative' => null] : null;
        }
        // Reconstructions binaires de RHEL : les avis Red Hat s'appliquent, avec une confiance réduite
        foreach (['rocky' => 'Rocky Linux', 'alma' => 'AlmaLinux', 'oracle' => 'Oracle Linux', 'centos stream' => 'CentOS Stream'] as $k => $label) {
            if (str_contains($n, $k)) {
                return preg_match('/\b(\d{1,2})(?:\.\d+)?\b/', $v !== '' ? $v : $n, $m) ? ['distro' => 'redhat', 'release' => $m[1], 'derivative' => $label] : null;
            }
        }
        return null;
    }

    public static function scheme(string $distro): string
    {
        return $distro === 'redhat' ? 'rpm' : 'dpkg';
    }

    /**
     * Paquets source candidats pour un paquet binaire inventorié (« openssh-server » → « openssh »).
     * @return list<string>
     */
    /**
     * Un paquet binaire peut être rattaché à un paquet source plus court que son nom (openssh-server → openssh),
     * sauf vers des sources trop génériques : « linux » (le noyau) seulement pour linux-image-*, linux-modules-*…,
     * jamais pour linux-base ou linux-firmware ; ni « lib », « python3 », « perl »…
     */
    public static function prefixAllowed(string $binary, string $source): bool
    {
        if (in_array($source, ['lib', 'python', 'python3', 'perl', 'ruby', 'node', 'golang', 'gir1.2', 'fonts', 'xserver', 'x11'], true)) {
            return false;
        }
        // Modules Perl (libyaml-tiny-perl) : leur source porte le nom complet, jamais celui d'une bibliothèque C
        if (str_ends_with($binary, '-perl')) {
            return false;
        }
        if ($source === 'linux') {
            return (bool) preg_match('/^linux-(image|modules|headers|tools|kbuild|buildinfo|cloud-tools)-/', $binary);
        }
        return true;
    }

    public static function sourceCandidates(string $binary): array
    {
        $binary = strtolower(trim($binary));
        $out = [$binary];
        $parts = explode('-', $binary);
        for ($i = count($parts) - 1; $i >= 1; $i--) {
            $out[] = implode('-', array_slice($parts, 0, $i));
        }
        return array_values(array_unique(array_filter($out, static fn($p) => strlen($p) >= 2)));
    }

    /**
     * Compare deux versions de paquet de la distribution (epoch géré pour rpm comme pour dpkg).
     */
    public static function compare(string $installed, string $fixed, string $distro): ?int
    {
        if ($distro !== 'redhat') {
            // dpkg : un epoch absent vaut 0, le comparateur dpkg le gère sur la version complète
            return VersionComparator::compare(trim($installed), trim($fixed), 'dpkg');
        }
        [$ie, $iv] = self::splitEpoch($installed);
        [$fe, $fv] = self::splitEpoch($fixed);
        // RPM : GLPI Agent ne remonte pas toujours l'epoch : on ne compare l'epoch que s'il est connu des deux côtés
        if ($ie !== null && $fe !== null && $ie !== $fe) {
            return $ie <=> $fe;
        }
        return VersionComparator::compare($iv, $fv, self::scheme($distro));
    }

    /** @return array{0:?int,1:string} */
    private static function splitEpoch(string $v): array
    {
        $v = trim($v);
        if (preg_match('/^(\d+):(.+)$/', $v, $m)) {
            return [(int) $m[1], $m[2]];
        }
        return [null, $v];
    }

    /**
     * Verdict d'un avis de distribution pour une version installée.
     * @param array<string,mixed> $advisory ligne de glpi_plugin_vulnwatch_distroadvisories
     * @return array{status:string, confidence:int, rule_text:string, reasons:list<string>, fixed_version:?string}
     */
    public static function verdict(array $advisory, string $installedName, string $installedVersion, ?string $derivative, string $matchKind): array
    {
        $distro = (string) $advisory['distro'];
        $label = self::LABELS[$distro] . ' ' . $advisory['release'];
        $ref = $advisory['advisory'] ? ' (' . $advisory['advisory'] . ')' : '';
        $reasons = [];
        $confidence = 95;
        if ($matchKind !== 'exact') {
            $reasons[] = $matchKind === 'binary'
                ? sprintf('Paquet binaire « %s » listé par l\'avis pour le paquet source « %s »', $installedName, $advisory['package'])
                : sprintf('Paquet « %s » rattaché au paquet source « %s » par son nom', $installedName, $advisory['package']);
            $confidence -= $matchKind === 'binary' ? 0 : 10;
        }
        if ($derivative !== null) {
            $reasons[] = sprintf('%s : avis Red Hat appliqué à une distribution dérivée, numéros de paquets à confirmer', $derivative);
            $confidence -= 20;
        }
        $rule = sprintf('Avis %s%s : paquet %s', $label, $ref, $advisory['package']);
        switch ($advisory['status']) {
            case 'not_affected':
                return self::out('not_affected', $confidence, $rule . ' non affecté', array_merge(['La distribution déclare ce paquet non affecté'], $reasons), null);
            case 'affected':
                return self::out('established', $confidence - 5, $rule . ' affecté, sans correctif publié',
                    array_merge([sprintf('Version %s affectée selon la distribution, aucun correctif publié à ce jour', $installedVersion)], $reasons), null);
            case 'wont_fix':
                return self::out('established', $confidence - 10, $rule . ' : ne sera pas corrigé',
                    array_merge(['La distribution a décidé de ne pas corriger (risque jugé faible) : à arbitrer, éventuellement par une acceptation de risque'], $reasons), null);
        }
        $fixed = (string) $advisory['fixed_version'];
        $cmp = self::compare($installedVersion, $fixed, $distro);
        if ($cmp === null) {
            return self::out('to_check', 40, $rule . ' corrigé en ' . $fixed,
                array_merge([sprintf('Version installée « %s » non comparable à la version corrigée « %s »', $installedVersion, $fixed)], $reasons), $fixed);
        }
        if ($cmp >= 0) {
            return self::out('not_affected', $confidence, $rule . ' corrigé en ' . $fixed,
                array_merge([sprintf('Version %s ≥ %s : correctif de la distribution installé (rétroportage)', $installedVersion, $fixed)], $reasons), null);
        }
        $status = $confidence >= 70 ? 'established' : 'to_check';
        return self::out($status, $confidence, $rule . ' corrigé en ' . $fixed,
            array_merge([sprintf('Version %s < %s, version corrigée par la distribution', $installedVersion, $fixed)], $reasons), $fixed);
    }

    private static function out(string $status, int $confidence, string $rule, array $reasons, ?string $fixed): array
    {
        return ['status' => $status, 'confidence' => max(5, min(100, $confidence)), 'rule_text' => $rule, 'reasons' => $reasons, 'fixed_version' => $fixed];
    }
}
