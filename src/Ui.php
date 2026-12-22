<?php

namespace GlpiPlugin\Vulnwatch;

/** Petits composants d'affichage partagés (toutes les valeurs sont échappées). */
final class Ui
{
    public const FINDING_LABELS = [
        'established'   => ['Correspondance établie', 'bg-danger'],
        'to_check'      => ['À vérifier', 'bg-warning text-dark'],
        'not_evaluated' => ['Non évalué', 'bg-secondary'],
        'not_affected'  => ['Non affecté', 'bg-success'],
        'rejected'      => ['Association rejetée', 'bg-light text-dark'],
    ];

    public const ITEM_STATE_LABELS = [
        'active'       => ['Ouvert', 'bg-danger'],
        'fixed'        => ['Corrigé', 'bg-success'],
        'unverified'   => ['Correction non confirmée', 'bg-warning text-dark'],
        'closed'       => ['Clos', 'bg-light text-dark'],
        'out_of_scope' => ['Hors périmètre', 'bg-light text-dark'],
    ];

    public static function e(mixed $v): string
    {
        return htmlescape((string) ($v ?? ''));
    }

    public static function badge(string $label, string $class): string
    {
        if (!str_contains($class, 'text-')) {
            $class .= ' text-white';
        }
        return "<span class='badge " . self::e($class) . "'>" . self::e($label) . '</span>';
    }

    public static function findingBadge(string $status): string
    {
        [$l, $c] = self::FINDING_LABELS[$status] ?? [$status, 'bg-secondary'];
        $l = __($l, 'vulnwatch');
        return self::badge($l, $c);
    }

    public static function itemStateBadge(string $state, bool $regression = false): string
    {
        [$l, $c] = self::ITEM_STATE_LABELS[$state] ?? [$state, 'bg-secondary'];
        $l = __($l, 'vulnwatch');
        return self::badge($l, $c) . ($regression ? ' ' . self::badge(__('Régression', 'vulnwatch'), 'bg-dark') : '');
    }

    public static function syncBadge(string $status): string
    {
        return match ($status) {
            'ok'    => self::badge('OK', 'bg-success'),
            'error' => self::badge(__('Erreur', 'vulnwatch'), 'bg-danger'),
            default => self::badge(__('Jamais synchronisé', 'vulnwatch'), 'bg-secondary'),
        };
    }

    public static function priorityBadge(array $p): string
    {
        $cls = ['P1' => 'bg-danger', 'P2' => 'bg-orange', 'P3' => 'bg-warning text-dark', 'P4' => 'bg-secondary'][$p['level']] ?? 'bg-secondary';
        $title = implode("\n", array_map(static fn($f) => $f[0] . ' : +' . $f[1], $p['factors']));
        $cls .= str_contains($cls, 'text-') ? '' : ' text-white';
        return "<span class='badge " . $cls . "' title='" . self::e($title) . "'>" . self::e($p['level'] . ' (' . $p['score'] . ')') . '</span>';
    }

    /** Critères de priorité en version courte (le détail est au survol du badge). */
    public static function priorityFactors(array $p): string
    {
        return "<div class='small text-muted'>" . self::e(implode(' · ', array_map(static fn($f) => ($f[2] ?? $f[0]) . ' +' . $f[1], $p['factors']))) . '</div>';
    }

    public static function confidence(int $c): string
    {
        $cls = $c >= 80 ? 'text-success' : ($c >= 50 ? 'text-warning' : 'text-muted');
        return "<span class='" . $cls . "' title='Fiabilité de la détection (indépendante de la gravité)'>" . $c . ' %</span>';
    }

    public static function cveLink(string $cveId, int $pk): string
    {
        return "<a href='" . self::e(Menu::url('cve.php', ['id' => $pk])) . "'>" . self::e($cveId) . '</a>';
    }

    public static function itemLink(string $itemtype, int $id): string
    {
        $item = getItemForItemtype($itemtype);
        if (!$item || !$item->getFromDB($id)) {
            return self::e($itemtype . ' #' . $id);
        }
        return "<a href='" . self::e($item->getLinkURL()) . "'>" . self::e($item->fields['name'] ?: ($itemtype . ' #' . $id)) . '</a>';
    }

    public static function reasons(?string $json): string
    {
        $list = json_decode((string) $json, true) ?: [];
        if ($list === []) {
            return '';
        }
        return '<ul class="mb-0 small">' . implode('', array_map(static fn($r) => '<li>' . self::e($r) . '</li>', $list)) . '</ul>';
    }

    public static function staleBadge(?string $lastInventory): string
    {
        if ($lastInventory === null || $lastInventory === '') {
            return self::badge(__('Jamais inventorié par agent', 'vulnwatch'), 'bg-warning text-dark');
        }
        $days = (int) floor((time() - strtotime($lastInventory)) / 86400);
        $age = $days <= 0 ? 'inventaire du jour' : sprintf(__('inventaire de %d j', 'vulnwatch'), $days);
        // Au-delà du seuil, le verdict n'est qu'à confirmer : le poste a pu être mis à jour depuis
        return Inventory::isStale($lastInventory)
            ? self::badge('À confirmer : ' . $age, 'bg-warning text-dark') . "<div class='small text-muted'>" . self::e(substr($lastInventory, 0, 10)) . '</div>'
            : "<span class='small text-muted'>" . self::e(substr($lastInventory, 0, 16)) . '</span><div class=\'small text-muted\'>' . self::e($age) . '</div>';
    }

    public static function card(string $title, string $value, string $sub = '', string $class = ''): string
    {
        return "<div class='col-sm-6 col-lg-3 mb-3'><div class='card " . self::e($class) . "'><div class='card-body'>"
            . "<div class='subheader'>" . self::e($title) . "</div><div class='h1 mb-1'>" . self::e($value) . '</div>'
            . ($sub !== '' ? "<div class='small text-muted'>" . $sub . '</div>' : '') . '</div></div></div>';
    }

    /** Probabilité d'exploitation EPSS (FIRST) sur 30 jours. */
    public static function epssBadge(mixed $score, mixed $percentile = null): string
    {
        if ($score === null || $score === '') {
            return '';
        }
        $s = (float) $score;
        $cls = $s >= 0.5 ? 'bg-danger text-white' : ($s >= 0.1 ? 'bg-warning text-dark' : 'bg-light text-dark border');
        $title = sprintf(__('EPSS (FIRST) : %.2f %% de probabilité d\'exploitation dans les 30 jours', 'vulnwatch'), $s * 100)
            . ($percentile !== null && $percentile !== '' ? sprintf(__(' — plus probable que %d %% des CVE', 'vulnwatch'), (int) floor((float) $percentile * 100)) : '');
        $txt = 'EPSS ' . ($s < 0.001 ? '<0,1' : rtrim(rtrim(number_format($s * 100, 1, ',', ''), '0'), ',')) . ' %';
        return "<span class='badge " . $cls . "' title='" . self::e($title) . "'>" . self::e($txt) . '</span>';
    }

    /** Origine de la détection : critères NVD, critères CVE.org (CNA / CISA) ou avis de distribution. */
    public static function sourceBadge(string $source): string
    {
        [$label, $title] = match ($source) {
            'distro' => ['avis distrib.', 'Décidé à partir de l\'avis de sécurité de la distribution (version du paquet, rétroportages pris en compte)'],
            'cve5'   => ['CVE.org', 'Critères publiés sur CVE.org par l\'éditeur (CNA) ou la CISA, en attendant la NVD'],
            'msrc'   => ['bulletin Microsoft', 'Décidé à partir du bulletin de sécurité Microsoft : build Windows corrigé et KB'],
            default  => ['', ''],
        };
        return $label === '' ? '' : " <span class='badge bg-light text-dark border' title='" . self::e($title) . "'>" . self::e($label) . '</span>';
    }

    /** Critère SQL de restriction aux entités actives de la session, sur un alias de table. */
    public static function entityCriteria(string $tableOrAlias, string $field = 'entities_id'): array
    {
        return getEntitiesRestrictCriteria($tableOrAlias, $field, '', false);
    }

    public static function header(string $title, string $option): void
    {
        \Html::header($title, '', 'tools', Menu::class, $option);
        self::nav($option);
    }

    /** Barre de navigation entre les pages du plugin (le menu GLPI n'affiche que l'entrée principale). */
    public static function nav(string $active): void
    {
        // Défilement horizontal sur téléphone, retour à la ligne sur grand écran
        echo "<ul class='nav nav-pills mb-3 flex-nowrap flex-md-wrap overflow-auto gap-1 pb-1' style='white-space:nowrap'>";
        foreach (Menu::pages() as $key => [$title, $page, $icon]) {
            $cls = $key === $active ? 'nav-link active' : 'nav-link';
            echo "<li class='nav-item'><a class='" . $cls . "' href='" . self::e(Menu::url($page)) . "'><i class='" . self::e($icon) . " me-1'></i>" . self::e($title) . '</a></li>';
        }
        echo '</ul>';
    }

    /**
     * Regroupe les lignes par actif (un actif peut avoir plusieurs logiciels concernés par la même CVE),
     * actifs triés par leur ligne la plus prioritaire, ordre d'origine conservé à l'intérieur.
     * @param list<array<string,mixed>> $rows
     * @return list<array<string,mixed>>
     */
    public static function groupByAsset(array $rows): array
    {
        $groups = [];
        foreach (array_values($rows) as $n => $r) {
            $groups[$r['itemtype'] . '|' . $r['items_id']][] = $r + ['_n' => $n];
        }
        $score = static fn(array $g) => max(array_map(static fn($r) => (int) ($r['priority']['score'] ?? 0), $g));
        uasort($groups, static fn($a, $b) => [$score($b), $a[0]['_n']] <=> [$score($a), $b[0]['_n']]);
        return array_merge(...array_values($groups));
    }

    /** @param list<array<string,mixed>> $rows */
    public static function assetCount(array $rows): int
    {
        return count(array_unique(array_map(static fn($r) => $r['itemtype'] . '|' . $r['items_id'], $rows)));
    }

    /** Repères pour l'extraction des chaînes (libellés des constantes ci-dessus) ; jamais appelée. */
    private static function i18nMarkers(): void
    {
        __('Correspondance établie', 'vulnwatch'); __('À vérifier', 'vulnwatch'); __('Non évalué', 'vulnwatch');
        __('Non affecté', 'vulnwatch'); __('Association rejetée', 'vulnwatch');
        __('Ouvert', 'vulnwatch'); __('Corrigé', 'vulnwatch'); __('Correction non confirmée', 'vulnwatch');
        __('Clos', 'vulnwatch'); __('Hors périmètre', 'vulnwatch');
    }

    /** CVE de tête d'une ligne, suivie du nombre des autres CVE de la même version. */
    public static function cveLead(array $r): string
    {
        $more = max(0, (int) ($r['cve_count'] ?? 1) - 1);
        $kev = (int) ($r['kev_count'] ?? 0);
        return self::cveLink((string) $r['cve_id'], (int) $r['plugin_vulnwatch_cves_id']) . (!empty($r['is_kev']) ? ' ' . self::badge(__('KEV', 'vulnwatch'), 'bg-dark') : '')
            . (!empty($r['is_hint']) ? ' ' . self::badge(__('Indice', 'vulnwatch'), 'bg-secondary') : '')
            . ($more > 0 ? "<div class='small text-muted'>" . self::e(sprintf(_n('+ %d autre CVE', '+ %d autres CVE', $more, 'vulnwatch'), $more))
                . ($kev > (!empty($r['is_kev']) ? 1 : 0) ? ' — ' . self::e(sprintf(__('%d exploitée(s)', 'vulnwatch'), $kev)) : '') . '</div>' : '');
    }
}
