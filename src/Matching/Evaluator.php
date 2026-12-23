<?php

namespace GlpiPlugin\Vulnwatch\Matching;

/**
 * Évaluation pure (sans base) d'un critère d'applicabilité contre une version relevée.
 * Toute la logique de décision est ici pour être testable et explicable.
 */
final class Evaluator
{
    public const ESTABLISHED   = 'established';
    public const TO_CHECK      = 'to_check';
    public const NOT_EVALUATED = 'not_evaluated';
    public const NOT_AFFECTED  = 'not_affected';

    /** Ordre de « gravité » pour combiner plusieurs critères d'une même CVE. */
    public const RANK = [self::ESTABLISHED => 4, self::TO_CHECK => 3, self::NOT_EVALUATED => 2, self::NOT_AFFECTED => 1];

    /** Familles d'OS reconnues pour target_sw. */
    private const TARGET_SW_FAMILY = [
        'windows' => 'windows', 'microsoft_windows' => 'windows',
        'linux' => 'linux', 'linux_kernel' => 'linux',
        'macos' => 'macos', 'mac_os_x' => 'macos', 'mac_os' => 'macos', 'macos_x' => 'macos',
        'android' => 'android', 'iphone_os' => 'ios', 'ios' => 'ios', 'ipados' => 'ios', 'ipad_os' => 'ios',
    ];

    /** Systèmes cités dans les conditions de la NVD (« avec l'un de : … ») → famille d'OS. */
    /**
     * Builds de début de chaque mise à jour cumulative (CU) d'Exchange : 3e nombre du build, par édition.
     * Source : Microsoft, « Exchange Server build numbers and release dates ».
     */
    private const EXCHANGE_CU = [
        '15.2' => [1 => 330, 2 => 397, 3 => 464, 4 => 529, 5 => 595, 6 => 659, 7 => 721, 8 => 792, 9 => 858, 10 => 922, 11 => 986, 12 => 1118, 13 => 1258, 14 => 1544, 15 => 1748],
        '15.1' => [1 => 396, 2 => 466, 3 => 544, 4 => 669, 5 => 845, 6 => 1034, 7 => 1261, 8 => 1415, 9 => 1466, 10 => 1531, 11 => 1591, 12 => 1713, 13 => 1779, 14 => 1847,
            15 => 1913, 16 => 1979, 17 => 2044, 18 => 2106, 19 => 2176, 20 => 2242, 21 => 2308, 22 => 2375, 23 => 2507],
        '15.0' => [1 => 620, 2 => 712, 3 => 775, 4 => 847, 5 => 913, 6 => 995, 7 => 1044, 8 => 1076, 9 => 1104, 10 => 1130, 11 => 1156, 12 => 1178, 13 => 1210,
            14 => 1236, 15 => 1263, 16 => 1293, 17 => 1320, 18 => 1347, 19 => 1365, 20 => 1367, 21 => 1395, 22 => 1473, 23 => 1497],
    ];

    /**
     * CU installée et CU exigée par un critère « cumulative_update_N » d'Exchange, ou null si ce n'est pas le cas
     * (autre produit, build hors table, Exchange SE qui n'a pas de CU numérotée comme 2019).
     * @return array{0:int,1:int}|null
     */
    public static function exchangeCu(string $vendorProduct, string $build, string $update): ?array
    {
        if ($vendorProduct !== 'microsoft:exchange_server' || !preg_match('/^cumulative_update_?(\d+)$/i', $update, $m)) {
            return null;
        }
        $seg = explode('.', trim($build));
        $line = ($seg[0] ?? '') . '.' . (int) ($seg[1] ?? -1);
        if (!isset(self::EXCHANGE_CU[$line]) || !isset($seg[2]) || !ctype_digit($seg[2])) {
            return null;
        }
        if ($line === '15.2' && (int) $seg[2] >= 2562) {
            return null; // Exchange SE
        }
        $cu = 0; // 0 = RTM
        foreach (self::EXCHANGE_CU[$line] as $n => $start) {
            if ((int) $seg[2] >= $start) {
                $cu = $n;
            }
        }
        return [$cu, (int) $m[1]];
    }

    /** Produits qui se mettent à jour d'eux-mêmes (navigateurs, messageries, visio, synchronisation). */
    private const SELF_UPDATING = ['google:chrome', 'microsoft:edge', 'microsoft:edge_chromium', 'mozilla:firefox', 'microsoft:teams', 'zoom:zoom', 'zoom:meetings',
        'zoom:workplace', 'cisco:webex_meetings', 'slack:slack', 'microsoft:onedrive', 'dropbox:dropbox', 'spotify:spotify', 'discord:discord', 'microsoft:visual_studio_code',
        'brave:brave', 'opera:opera_browser', 'vivaldi:vivaldi', 'adobe:acrobat_reader_dc', 'adobe:acrobat_dc', 'adobe:creative_cloud', 'whatsapp:whatsapp', 'signal:signal-desktop',
        'telegram:telegram_desktop', 'microsoft:edge_webview2', 'google:drive', 'anydesk:anydesk', 'teamviewer:teamviewer', 'notion:notion', 'github:desktop'];

    /**
     * Version factice d'Acrobat / Reader (26.0.0.1, 23.0.0.0, 24.0.0.1) : aucune version publiée n'a cette forme
     * (les vraies sont du type 25.001.20531). Comparée à la NVD, elle masquerait ou inventerait des failles.
     */
    public static function placeholderVersion(string $name, string $version): bool
    {
        return (bool) preg_match('/acrobat|adobe reader/i', $name) && (bool) preg_match('/^\d{2}\.0\.0\.\d+$/', trim($version));
    }

    /** Version de la forme « NN.0.0.0 » (16.0.0.0) : numéro générique de l'installeur, peu fiable. */
    public static function genericVersion(string $version): bool
    {
        return (bool) preg_match('/^\d+\.0\.0\.0$/', trim($version));
    }

    private const OS_CPE_FAMILY = [
        'microsoft:windows' => 'windows', 'apple:macos' => 'macos', 'apple:mac_os_x' => 'macos', 'apple:mac_os' => 'macos',
        'apple:iphone_os' => 'ios', 'apple:ipados' => 'ios', 'google:android' => 'android',
        'linux:linux_kernel' => 'linux', 'canonical:ubuntu_linux' => 'linux', 'debian:debian_linux' => 'linux',
        'redhat:enterprise_linux' => 'linux', 'fedoraproject:fedora' => 'linux', 'suse:linux_enterprise_server' => 'linux',
    ];

    /**
     * Famille d'OS d'un élément de condition (« microsoft:windows_11_23h2 ≥ … », « apple:macos »), null si ce
     * n'est pas un système connu.
     */
    public static function conditionOsFamily(string $item): ?string
    {
        $vp = strtolower(trim(explode(' ', trim($item), 2)[0]));
        if (isset(self::OS_CPE_FAMILY[$vp])) {
            return self::OS_CPE_FAMILY[$vp];
        }
        if (str_starts_with($vp, 'microsoft:windows')) {
            return 'windows';
        }
        return null;
    }

    /**
     * @param array<string,mixed> $criterion ligne de glpi_plugin_vulnwatch_criteria
     * @param array{status:string,confidence:int} $mapping association logiciel → produit
     * @param array{os_families?:list<string>, arch?:string} $context
     * @return array{status:string, confidence:int, rule_text:string, reasons:list<string>, fixed_version:?string}
     */
    public static function evaluate(array $criterion, string $version, array $mapping, array $context = []): array
    {
        $reasons = [];
        $unverifiable = false; // une condition nécessaire non vérifiable impose « À vérifier »
        $rule = self::describeRule($criterion);
        $version = trim($version);
        $confidence = (int) $mapping['confidence'];

        if ($version === '' || !VersionComparator::isComparable($version)) {
            return self::out(self::NOT_EVALUATED, 0, $rule, ['Version absente ou non comparable dans l\'inventaire (« ' . $version . ' »)'], null);
        }

        $scheme = 'generic';
        $distro = VersionComparator::looksLikeDistroPackage($version);
        $raw = $version;
        if ($distro) {
            // Les plages NVD portent sur la version amont : on compare la partie amont (sans epoch ni révision
            // de paquet), puis le résultat reste « À vérifier » à cause des rétroportages possibles.
            $version = VersionComparator::upstreamPart($version);
        }

        $hasRange = self::filled($criterion['version_start_including'] ?? null) || self::filled($criterion['version_start_excluding'] ?? null)
            || self::filled($criterion['version_end_including'] ?? null) || self::filled($criterion['version_end_excluding'] ?? null);
        $cpeVersion = (string) ($criterion['cpe_version'] ?? '*');
        $fixed = null;

        // Versions exprimées en année par la source (Exchange 2016, SQL Server 2019, Office 2010, LabVIEW 2021)
        // face au numéro de build de l'inventaire (15.1.x, 15.0.x, 14.0.x, 21.0.x) : comparer 15.1 à 2016 donnerait
        // « non affecté » à tort. On lit l'édition dans le nom du logiciel ou dans la numérotation connue de l'éditeur ;
        // à défaut, « non évalué ».
        $bounds = array_filter([$cpeVersion, $criterion['version_start_including'] ?? null, $criterion['version_start_excluding'] ?? null,
            $criterion['version_end_including'] ?? null, $criterion['version_end_excluding'] ?? null], static fn($b) => self::filled($b) && $b !== '*' && $b !== '-');
        if (array_filter($bounds, static fn($b) => self::isYearVersion((string) $b)) !== [] && !self::isYearVersion($version)) {
            $year = self::editionYear((string) ($criterion['vendor'] ?? '') . ':' . (string) ($criterion['product'] ?? ''), $version, (string) ($context['name'] ?? ''));
            if ($year === null) {
                return self::out(self::NOT_EVALUATED, 0, $rule, [sprintf('La source désigne les versions par année (%s) et l\'inventaire par numéro de build (%s) : édition non déterminable, à vérifier à la main',
                    implode(', ', array_map('strval', $bounds)), $version)], null);
            }
            $reasons[] = sprintf('Build %s lu comme l\'édition %s', $version, $year);
            $version = $year;
            $distro = false;
        }

        if ($hasRange) {
            $checks = [
                ['version_start_including', static fn(int $c) => $c >= 0],
                ['version_start_excluding', static fn(int $c) => $c > 0],
                ['version_end_including',   static fn(int $c) => $c <= 0],
                ['version_end_excluding',   static fn(int $c) => $c < 0],
            ];
            foreach ($checks as [$field, $ok]) {
                $bound = $criterion[$field] ?? null;
                if (!self::filled($bound)) {
                    continue;
                }
                $cmp = VersionComparator::compare($version, (string) $bound, $scheme);
                if ($cmp === null) {
                    return self::out(self::NOT_EVALUATED, 0, $rule, ['Borne de la source non comparable : ' . $bound], null);
                }
                if (!$ok($cmp)) {
                    return self::out(self::NOT_AFFECTED, $confidence, $rule, [sprintf('Version %s hors de la plage affectée', $version)], null);
                }
            }
            if (self::filled($criterion['version_end_excluding'] ?? null)) {
                $fixed = (string) $criterion['version_end_excluding'];
            } elseif (self::filled($criterion['version_end_including'] ?? null)) {
                $fixed = '> ' . $criterion['version_end_including'];
            }
            $reasons[] = sprintf('Version %s dans la plage affectée', $version);
        } elseif ($cpeVersion !== '*' && $cpeVersion !== '-' && $cpeVersion !== '') {
            $cmp = VersionComparator::compare($version, $cpeVersion, $scheme);
            if ($cmp === null) {
                return self::out(self::NOT_EVALUATED, 0, $rule, ['Version de la source non comparable : ' . $cpeVersion], null);
            }
            if ($cmp !== 0) {
                return self::out(self::NOT_AFFECTED, $confidence, $rule, [sprintf('Version %s différente de la version affectée %s', $version, $cpeVersion)], null);
            }
            $reasons[] = sprintf('Version %s égale à la version affectée', $version);
            $update = (string) ($criterion['cpe_update'] ?? '*');
            $cu = self::exchangeCu((string) ($criterion['vendor'] ?? '') . ':' . (string) ($criterion['product'] ?? ''), $raw, $update);
            if ($cu !== null) {
                [$installedCu, $requiredCu] = $cu;
                if ($installedCu > $requiredCu) {
                    return self::out(self::NOT_AFFECTED, $confidence, $rule, [sprintf('Build %s = CU%d, plus récente que la CU%d affectée', $raw, $installedCu, $requiredCu)], null);
                }
                if ($installedCu === $requiredCu) {
                    // Même CU : la correction arrive par une mise à jour de sécurité (SU) sur cette CU
                    $reasons[] = sprintf('Build %s = CU%d, la CU affectée : vérifier que la dernière mise à jour de sécurité (SU) de cette CU est installée', $raw, $installedCu);
                    $confidence -= 20;
                } else {
                    // CU plus ancienne : plus maintenue, elle ne reçoit plus de correctif
                    $reasons[] = sprintf('Build %s = CU%d, plus ancienne que la CU%d affectée et plus maintenue : passer à une CU récente', $raw, $installedCu, $requiredCu);
                    $confidence -= 20;
                }
                $unverifiable = true;
                $update = '*';
            }
            if ($update !== '*' && $update !== '-' && $update !== '') {
                $reasons[] = 'Condition non vérifiable : mise à jour/édition « ' . $update . ' » requise par la source';
                $confidence -= 30;
                $unverifiable = true;
            }
        } else {
            $vp = (string) ($criterion['vendor'] ?? '') . ':' . (string) ($criterion['product'] ?? '');
            if (in_array($vp, self::SELF_UPDATING, true) && empty($context['kev'])) {
                // Produit qui se met à jour seul : une entrée « toutes versions » vise surtout les anciennes versions,
                // la signaler sur chaque poste noierait le reste. Gardée si la faille est exploitée (KEV).
                return self::out(self::NOT_EVALUATED, max(0, $confidence - 50), $rule,
                    ['La source ne borne pas les versions affectées (« toutes versions »)', 'Produit qui se met à jour seul : non évalué tant que la faille n\'est pas exploitée (CISA KEV)'], null);
            }
            $reasons[] = 'La source ne borne pas les versions affectées (« toutes versions ») : vérification manuelle nécessaire';
            $confidence -= 40;
            $unverifiable = true;
        }

        // Plateforme cible (target_sw) : vérifiable seulement si l'OS des actifs est connu
        $target = strtolower((string) ($criterion['target_sw'] ?? '*'));
        if ($target !== '*' && $target !== '-' && $target !== '') {
            $family = self::TARGET_SW_FAMILY[$target] ?? (str_starts_with($target, 'windows') ? 'windows' : null);
            $families = array_values(array_unique($context['os_families'] ?? []));
            if ($family === null || $families === [] || in_array('unknown', $families, true)) {
                $reasons[] = 'Condition non vérifiable : plateforme cible « ' . $target . ' »';
                $confidence -= 20;
                $unverifiable = true;
            } elseif (!in_array($family, $families, true)) {
                return self::out(self::NOT_AFFECTED, $confidence, $rule, ['Plateforme cible « ' . $target . ' » absente des actifs concernés'], null);
            } elseif (count($families) > 1) {
                $reasons[] = 'Plateforme cible « ' . $target . ' » vérifiée pour une partie des actifs seulement';
                $confidence -= 10;
                $unverifiable = true;
            } else {
                $reasons[] = 'Plateforme cible « ' . $target . ' » vérifiée par l\'OS inventorié';
            }
        }

        // Matériel cible (target_hw) : l'inventaire logiciel ne permet pas de le vérifier de façon fiable
        $hw = strtolower((string) ($criterion['target_hw'] ?? '*'));
        if ($hw !== '*' && $hw !== '-' && $hw !== '') {
            $reasons[] = 'Condition non vérifiable : matériel/architecture cible « ' . $hw . ' »' . (!empty($context['arch']) ? ' (architecture inventoriée : ' . $context['arch'] . ')' : '');
            $confidence -= 20;
            $unverifiable = true;
        }

        if (!empty($criterion['conditions'])) {
            // Conditions « système » (« avec l'un de : microsoft:windows… | apple:macos ») : vérifiées par l'OS
            // inventorié. Les autres (logiciel associé, négation…) restent non vérifiables.
            $families = array_values(array_unique($context['os_families'] ?? []));
            $known = $families !== [] && !in_array('unknown', $families, true);
            $other = [];
            foreach (explode("\n", (string) $criterion['conditions']) as $line) {
                $line = trim($line);
                if (!preg_match('/^avec l\'un de : (.+)$/u', $line, $mm) || !$known) {
                    $other[] = $line;
                    continue;
                }
                $truncated = str_ends_with($mm[1], ' …');
                $items = array_map('trim', explode(' | ', preg_replace('/ …$/u', '', $mm[1])));
                $fams = array_map([self::class, 'conditionOsFamily'], $items);
                if (in_array(null, $fams, true)) {
                    $other[] = $line; // pas seulement des systèmes
                    continue;
                }
                $match = array_intersect(array_unique($fams), $families);
                if ($match === [] && !$truncated) {
                    return self::out(self::NOT_AFFECTED, $confidence, $rule, ['Ne concerne que ' . implode(', ', array_unique($fams)) . ' : système des actifs différent (' . implode(', ', $families) . ')'], null);
                }
                if ($match === []) {
                    $other[] = $line;
                } elseif (count($families) > 1) {
                    $reasons[] = 'Système requis (' . implode(', ', array_unique($fams)) . ') présent sur une partie des actifs seulement';
                    $confidence -= 10;
                    $unverifiable = true;
                } else {
                    $reasons[] = 'Système requis (' . implode(', ', array_unique($fams)) . ') vérifié par l\'OS inventorié';
                }
            }
            if ($other !== []) {
                $reasons[] = 'Conditions de configuration non vérifiables depuis l\'inventaire : ' . implode(' ; ', $other);
                $confidence -= 30;
                $unverifiable = true;
            }
        }

        if ($distro) {
            $reasons[] = sprintf('Paquet de distribution Linux (%s, version amont %s) : correctif possiblement rétroporté sans changement de version amont, à confirmer avec l\'avis de la distribution', $raw, $version);
            $confidence -= 40;
            $unverifiable = true;
        }

        if (str_starts_with((string) ($criterion['source'] ?? 'nvd'), 'cve5')) {
            $reasons[] = 'Critère issu de CVE.org (' . (($criterion['source'] ?? '') === 'cve5-adp' ? 'CISA Vulnrichment' : 'éditeur/CNA') . ') : la NVD n\'a pas encore publié ses critères';
            $confidence -= 5;
        }

        $mappingTrusted = in_array($mapping['status'], ['auto', 'validated'], true);
        if (!$mappingTrusted) {
            $reasons[] = 'Association logiciel → produit non validée (' . $mapping['status'] . ')';
            $confidence = min($confidence, 50);
        }

        $confidence = max(5, min(100, $confidence));
        $status = ($mappingTrusted && !$unverifiable && $confidence >= 70) ? self::ESTABLISHED : self::TO_CHECK;
        return self::out($status, $confidence, $rule, $reasons, $fixed);
    }

    /** Année d'édition au sens de la NVD (« 2016 », « 2008_r2 »), pas un numéro de build. */
    public static function isYearVersion(string $v): bool
    {
        return preg_match('/^(19[89]\d|20[0-4]\d)(_?r2)?$/i', trim($v)) === 1;
    }

    /** Année d'édition écrite dans le nom du logiciel (« Microsoft Exchange Server 2016 », « SQL Server 2008 R2 »). */
    public static function yearFromName(string $name): ?string
    {
        if (preg_match('/(?<![\d.])(19[89]\d|20[0-4]\d)(?![\d.])(\s*r2\b)?/i', $name, $m) === 1) {
            return $m[1] . (!empty($m[2]) ? '_r2' : '');
        }
        return null;
    }

    /**
     * Numérotation connue des éditeurs : majeure (ou majeure.mineure) du build → année d'édition NVD.
     * Seules les correspondances sans ambiguïté figurent ici (Office 16.x couvre 2016 à 2024 : absent).
     */
    private const YEAR_BY_BUILD = [
        'microsoft:exchange_server' => ['8' => '2007', '14' => '2010', '15.0' => '2013', '15.1' => '2016', '15.2' => '2019'],
        'microsoft:sql_server' => ['9' => '2005', '10.0' => '2008', '10.50' => '2008_r2', '11' => '2012', '12' => '2014', '13' => '2016', '14' => '2017', '15' => '2019', '16' => '2022', '17' => '2025'],
        'microsoft:visual_studio' => ['9' => '2008', '10' => '2010', '11' => '2012', '12' => '2013', '14' => '2015'],
        'microsoft:office' => ['11' => '2003', '12' => '2007', '14' => '2010', '15' => '2013'],
        'microsoft:sharepoint_server' => ['12' => '2007', '14' => '2010', '15' => '2013'],
    ];

    public static function editionYear(string $vendorProduct, string $version, string $name): ?string
    {
        if (($y = self::yearFromName($name)) !== null) {
            return $y;
        }
        $seg = explode('.', trim($version));
        $map = self::YEAR_BY_BUILD[$vendorProduct] ?? null;
        if ($map !== null && ctype_digit($seg[0] ?? '')) {
            // Exchange 2019 et Subscription Edition partagent la majeure 15.2 : SE à partir du build 2562
            if ($vendorProduct === 'microsoft:exchange_server' && $seg[0] === '15' && ($seg[1] ?? '') === '2' && (int) ($seg[2] ?? 0) >= 2562) {
                return null;
            }
            $minor = isset($seg[1]) && ctype_digit($seg[1]) ? (string) (int) $seg[1] : '0';
            return $map[$seg[0] . '.' . $minor] ?? $map[$seg[0] . '.' . ($seg[1] ?? '')] ?? $map[(string) (int) $seg[0]] ?? null;
        }
        // NI LabVIEW : version 21.0 = édition 2021
        if ($vendorProduct === 'ni:labview' && ctype_digit($seg[0] ?? '') && (int) $seg[0] >= 8 && (int) $seg[0] < 100) {
            return (string) (2000 + (int) $seg[0]);
        }
        return null;
    }

    public static function describeRule(array $c): string
    {
        $prefix = match ((string) ($c['source'] ?? 'nvd')) {
            'cve5-adp' => '[CVE.org – CISA Vulnrichment] ',
            'cve5-cna' => '[CVE.org – éditeur/CNA] ',
            default    => '',
        };
        $s = $prefix . ($c['vendor'] ?? '?') . ':' . ($c['product'] ?? '?');
        $v = (string) ($c['cpe_version'] ?? '*');
        if ($v !== '*' && $v !== '') {
            $s .= ' = ' . $v;
        }
        foreach (['version_start_including' => '≥', 'version_start_excluding' => '>', 'version_end_including' => '≤', 'version_end_excluding' => '<'] as $k => $op) {
            if (self::filled($c[$k] ?? null)) {
                $s .= ' ' . $op . ' ' . $c[$k];
            }
        }
        if (($c['target_sw'] ?? '*') !== '*' && ($c['target_sw'] ?? '') !== '-') {
            $s .= ' [plateforme ' . $c['target_sw'] . ']';
        }
        return $s . ' (' . ($c['criteria'] ?? '') . ')';
    }

    private static function filled(mixed $v): bool
    {
        return $v !== null && $v !== '';
    }

    private static function out(string $status, int $confidence, string $rule, array $reasons, ?string $fixed): array
    {
        return ['status' => $status, 'confidence' => $confidence, 'rule_text' => $rule, 'reasons' => $reasons, 'fixed_version' => $fixed];
    }

    /** Combine les résultats de plusieurs critères d'une même CVE : le plus significatif l'emporte. */
    public static function combine(array $results): ?array
    {
        $best = null;
        foreach ($results as $r) {
            if ($best === null || self::RANK[$r['status']] > self::RANK[$best['status']]
                || (self::RANK[$r['status']] === self::RANK[$best['status']] && $r['confidence'] > $best['confidence'])) {
                $best = $r;
            }
        }
        return $best;
    }

    /** Famille d'OS d'après le nom inventorié. */
    public static function osFamily(?string $osName): string
    {
        $n = strtolower((string) $osName);
        return match (true) {
            $n === '' => 'unknown',
            str_contains($n, 'windows') => 'windows',
            str_contains($n, 'android') => 'android',
            (bool) preg_match('/\b(ios|ipados|iphone)\b/', $n) => 'ios',
            str_contains($n, 'mac') || str_contains($n, 'darwin') => 'macos',
            (bool) preg_match('/linux|ubuntu|debian|centos|red ?hat|rhel|fedora|suse|alma|rocky|mint|arch/', $n) => 'linux',
            default => 'other',
        };
    }
}
