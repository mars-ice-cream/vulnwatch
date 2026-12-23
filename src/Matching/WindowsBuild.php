<?php

namespace GlpiPlugin\Vulnwatch\Matching;

/**
 * Identification d'une version de Windows, côté inventaire GLPI et côté bulletins Microsoft.
 *
 * Chaque version de Windows a son numéro de build de base (19045 = Windows 10 22H2,
 * 22631 = Windows 11 23H2, 20348 = Server 2022…). Microsoft publie, par produit, le build
 * complet qui corrige une CVE (10.0.22631.7219). GLPI Agent remonte le build de base
 * (noyau 10.0.22631) et, depuis la version 1.5, la révision dans le champ « service pack »
 * (22631.7219). La clé « famille|build de base|architecture » relie les deux.
 */
final class WindowsBuild
{
    /** Libellés usuels des builds de base, pour l'affichage. */
    public const RELEASES = [
        '10240' => 'Windows 10 1507', '14393' => 'Windows 10 1607 / Server 2016', '17763' => 'Windows 10 1809 / Server 2019',
        '19042' => 'Windows 10 20H2', '19043' => 'Windows 10 21H1', '19044' => 'Windows 10 21H2', '19045' => 'Windows 10 22H2', '20348' => 'Windows Server 2022',
        '22000' => 'Windows 11 21H2', '22621' => 'Windows 11 22H2', '22631' => 'Windows 11 23H2', '25398' => 'Windows Server 23H2',
        '26100' => 'Windows 11 24H2 / Server 2025', '26200' => 'Windows 11 25H2', '9600' => 'Windows 8.1 / Server 2012 R2', '9200' => 'Server 2012',
    ];

    /**
     * Contexte d'un actif Windows à partir des champs de GLPI.
     * @return array{family:string, base:string, arch:string, build:?string, label:string}|null null si ce n'est pas Windows
     */
    public static function fromInventory(?string $osName, ?string $kernel, ?string $servicePack, ?string $arch, ?string $osVersion = null): ?array
    {
        $name = (string) $osName;
        if (!preg_match('/windows/i', $name)) {
            return null;
        }
        $family = preg_match('/server/i', $name) ? 'server' : 'client';
        $base = null;
        if (preg_match('/^\s*10\.0\.(\d{4,5})/', (string) $kernel, $m) || preg_match('/^\s*6\.[1-3]\.(\d{4})/', (string) $kernel, $m)) {
            $base = $m[1];
        }
        $build = null;
        // GLPI Agent ≥ 1.5 : service pack = « build.UBR » (ex. 22631.4602)
        if (preg_match('/^\s*(\d{4,5})\.(\d{1,6})\s*$/', (string) $servicePack, $m)) {
            $base ??= $m[1];
            if ($m[1] === $base) {
                $build = (str_starts_with((string) $kernel, '6.') ? substr((string) $kernel, 0, 3) : '10.0') . '.' . $m[1] . '.' . $m[2];
            }
        } elseif (preg_match('/^\s*10\.0\.(\d{4,5})\.(\d{1,6})\s*$/', (string) $kernel, $m)) {
            $base = $m[1];
            $build = trim((string) $kernel);
        }
        if ($base === null) {
            return null;
        }
        $a = strtolower((string) $arch);
        $archKey = str_contains($a, 'arm') ? 'arm64' : (str_contains($a, '32') || str_contains($a, '86') && !str_contains($a, '64') ? 'x86' : 'x64');
        // Ancien numéro « 2009 » (ReleaseId figé depuis 20H2) ou version vide : la vraie version se lit dans le build
        $ver = trim((string) $osVersion);
        if (($ver === '' || $ver === '2009') && isset(self::RELEASES[$base]) && preg_match('/\b(\d\dH\d)\b/', self::RELEASES[$base], $rm)) {
            $ver = $rm[1];
        }
        $label = trim(preg_replace('/^microsoft\s+/i', '', $name) . ' ' . $ver);
        return ['family' => $family, 'base' => $base, 'arch' => $archKey, 'build' => $build, 'label' => $label];
    }

    /**
     * Clé d'un produit des bulletins Microsoft (« Windows 11 Version 23H2 for x64-based Systems »).
     * @return array{family:string, arch:string}|null null si ce n'est pas un Windows
     */
    public static function fromMsrcProduct(string $product): ?array
    {
        if (!preg_match('/^Windows (10|11|Server|8\.1|RT 8\.1|7)\b/i', trim($product))) {
            return null;
        }
        $family = stripos($product, 'Windows Server') === 0 ? 'server' : 'client';
        $arch = 'x64';
        if (preg_match('/ARM64-based/i', $product)) {
            $arch = 'arm64';
        } elseif (preg_match('/32-bit Systems|x86/i', $product)) {
            $arch = 'x86';
        }
        return ['family' => $family, 'arch' => $arch];
    }

    /** Build de base d'un numéro complet (10.0.22631.7219 → 22631). */
    public static function base(string $fullBuild): ?string
    {
        return preg_match('/^\d+\.\d+\.(\d{4,5})(?:\.\d+)?$/', trim($fullBuild), $m) ? $m[1] : null;
    }

    public static function key(string $family, string $base, string $arch): string
    {
        return $family . '|' . $base . '|' . $arch;
    }

    /** Comparaison numérique de deux builds complets (même build de base). */
    public static function compare(string $a, string $b): int
    {
        $pa = array_map('intval', explode('.', trim($a)));
        $pb = array_map('intval', explode('.', trim($b)));
        for ($i = 0; $i < max(count($pa), count($pb)); $i++) {
            $c = ($pa[$i] ?? 0) <=> ($pb[$i] ?? 0);
            if ($c !== 0) {
                return $c;
            }
        }
        return 0;
    }

    public static function releaseLabel(string $base): string
    {
        return self::RELEASES[$base] ?? ('build ' . $base);
    }
}
