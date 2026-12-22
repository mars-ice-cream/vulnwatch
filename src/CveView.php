<?php

namespace GlpiPlugin\Vulnwatch;

use Html;

/**
 * Vue principale : une entrée par CVE, et à l'intérieur tous les actifs concernés.
 * Les CVE sont triées par priorité (la plus haute de leurs actifs), puis par nombre d'actifs.
 */
final class CveView
{
    /**
     * @param list<array<string,mixed>> $rows lignes de Report::items()
     */
    public static function render(array $rows, bool $canTicket, int $openFirst = 3, ?int $limit = null, bool $showAccepted = false): void
    {
        $canAccept = \Session::haveRight(Menu::$rightname, UPDATE);
        $hidden = 0;
        if (!$showAccepted) {
            $before = count($rows);
            $rows = array_values(array_filter($rows, static fn($r) => empty($r['exc_id'])));
            $hidden = $before - count($rows);
        }
        $groups = self::group($rows);
        if ($hidden > 0) {
            echo "<p class='small text-muted'><i class='ti ti-shield-check me-1'></i>" . Ui::e(sprintf(__('%d rattachement(s) en risque accepté masqué(s).', 'vulnwatch'), $hidden))
                . " <a href='" . Ui::e(Menu::url('exception.php')) . "'>" . __('Voir les acceptations', 'vulnwatch') . '</a></p>';
        }
        if ($groups === []) {
            echo "<p class='text-muted'>" . __('Aucun actif concerné dans votre périmètre. Une absence de résultat ne prouve pas l\'absence de vulnérabilité : voir la couverture.', 'vulnwatch') . '</p>';
            return;
        }
        $total = count($groups);
        // Pagination : 40 CVE par page (au lieu de tout construire d'un coup sur un gros parc)
        $perPage = 40;
        $page = max(1, (int) ($_GET['p'] ?? 1));
        if ($limit !== null) {
            $groups = array_slice($groups, 0, $limit);
        } else {
            $groups = array_slice($groups, ($page - 1) * $perPage, $perPage);
        }
        Inventory::prefetch(array_merge(...array_map(static fn($g) => array_slice($g['rows'], 0, self::MAX_ROWS), $groups ?: [['rows' => []]])));
        $canSelect = $canTicket || $canAccept;
        if ($canSelect) {
            echo "<form method='post' action='" . Ui::e(Menu::url($canTicket ? 'campaign.form.php' : 'exception.form.php')) . "'>";
        }
        foreach ($groups as $n => $g) {
            self::renderGroup($g, $canSelect, $n < $openFirst);
        }
        if ($limit === null && $total > $perPage) {
            $pages = (int) ceil($total / $perPage);
            echo "<nav class='my-2 d-flex flex-wrap gap-1 align-items-center small'>" . Ui::e(sprintf(__('%d CVE — page %d/%d :', 'vulnwatch'), $total, $page, $pages));
            for ($p = 1; $p <= $pages; $p++) {
                echo $p === $page ? " <strong class='px-1'>$p</strong>" : " <a class='px-1' href='" . Ui::e(Menu::url('cve.php', array_merge(array_diff_key($_GET, ['p' => 1]), ['p' => $p]))) . "'>$p</a>";
            }
            echo '</nav>';
        }
        if ($limit !== null && $total > $limit) {
            echo "<p><a href='" . Ui::e(Menu::url('cve.php')) . "'>" . Ui::e(sprintf(__('Voir les %d CVE', 'vulnwatch'), $total)) . '</a></p>';
        }
        if ($canSelect) {
            echo "<div class='sticky-bottom bg-body py-2 border-top'>";
            if ($canTicket) {
                echo Html::submit(__('Créer ou compléter le ticket de campagne pour les actifs cochés', 'vulnwatch'), ['name' => 'add_to_campaign', 'class' => 'btn btn-primary'])
                    . " <label class='small me-2'><input type='checkbox' class='form-check-input me-1' name='include_stale' value='1'>" . Ui::e(sprintf(__('inclure les inventaires de plus de %d j', 'vulnwatch'), Config::getInt('stale_days'))) . '</label>'
                    . " <span class='small text-muted me-3'>" . __('Un ticket par entité et par logiciel ; jamais de ticket créé automatiquement.', 'vulnwatch') . '</span>';
            }
            if (\Session::haveRight(Menu::$rightname, UPDATE)) {
                echo "<button type='submit' name='request_inventory' value='1' class='btn btn-outline-primary me-2' formaction='" . Ui::e(Menu::url('campaign.form.php')) . "' title='"
                    . Ui::e(__('Même appel que « Forcer l\'inventaire » de GLPI, pour vérifier un constat avant d\'ouvrir un ticket', 'vulnwatch')) . "'><i class='ti ti-refresh me-1'></i>"
                    . __('Demander un inventaire', 'vulnwatch') . '</button>';
            }
            if ($canAccept) {
                self::acceptForm();
            }
            echo '</div>';
            Html::closeForm();
        }
    }

    /** Saisie d'une acceptation de risque pour les actifs cochés (même formulaire, autre destination). */
    private static function acceptForm(): void
    {
        $max = date('Y-m-d', strtotime('+' . RiskAcceptance::MAX_DAYS . ' days'));
        echo "<details class='d-inline-block align-top'><summary class='btn btn-outline-secondary'><i class='ti ti-shield-check me-1'></i>" . __('Accepter le risque…', 'vulnwatch') . '</summary>';
        echo "<div class='card card-body mt-2' style='max-width:640px'>";
        echo "<p class='small text-muted mb-2'>" . __('Les actifs cochés sortent des listes « à traiter » et ne déclenchent plus d\'alerte jusqu\'à l\'échéance. À échéance, ils reviennent et une alerte est envoyée. Tout est tracé.', 'vulnwatch') . '</p>';
        echo "<label class='form-label'>" . __('Motif (compensation, contrainte métier…)', 'vulnwatch') . " *</label><textarea name='reason' class='form-control mb-2' rows='2' minlength='10'></textarea>";
        echo "<div class='row g-2'><div class='col'><label class='form-label'>" . __('Échéance', 'vulnwatch') . " *</label><input type='date' name='date_end' class='form-control' min='" . date('Y-m-d', strtotime('+1 day')) . "' max='" . $max . "'></div>";
        echo "<div class='col'><label class='form-label'>" . __('Validé par', 'vulnwatch') . ' *</label>';
        \User::dropdown(['name' => 'users_id_validator', 'right' => 'all', 'used' => [(int) \Session::getLoginUserID()], 'entity' => $_SESSION['glpiactiveentities'] ?? 0, 'value' => 0, 'width' => '100%']);
        echo '</div></div>';
        echo "<div class='mt-2'><button type='submit' name='accept_risk' value='1' class='btn btn-secondary' formaction='" . Ui::e(Menu::url('exception.form.php')) . "'>"
            . __('Enregistrer l\'acceptation pour les actifs cochés', 'vulnwatch') . '</button></div>';
        echo '</div></details>';
    }

    /** @return list<array<string,mixed>> */
    public static function group(array $rows): array
    {
        $groups = [];
        foreach ($rows as $r) {
            if (!in_array($r['state'], ['active', 'unverified'], true)) {
                continue;
            }
            $k = (int) $r['plugin_vulnwatch_cves_id'];
            $g = &$groups[$k];
            $g ??= ['cve' => $r, 'rows' => [], 'max' => $r['priority'], 'count' => ['established' => 0, 'to_check' => 0, 'not_evaluated' => 0],
                'assets' => [], 'software' => [], 'fixed' => [], 'stale' => 0];
            $g['rows'][] = $r;
            if ($r['priority']['score'] > $g['max']['score']) {
                $g['max'] = $r['priority'];
            }
            if (isset($g['count'][$r['fstatus']])) {
                $g['count'][$r['fstatus']]++;
            }
            $g['assets'][$r['itemtype'] . $r['items_id']] = true;
            $g['software'][$r['software'] . ' ' . $r['version_found']] = true;
            if (!empty($r['fixed_version'])) {
                $g['fixed'][$r['fixed_version']] = true;
            }
            unset($g);
        }
        $groups = array_values($groups);
        usort($groups, static fn($a, $b) => [$b['max']['score'], count($b['assets'])] <=> [$a['max']['score'], count($a['assets'])]);
        return $groups;
    }

    /** Lignes affichées par CVE dans la liste ; la page de la CVE les montre toutes. */
    public const MAX_ROWS = 25;

    private static function renderGroup(array $g, bool $canTicket, bool $open): void
    {
        $c = $g['cve'];
        $id = 'vwcve' . (int) $c['plugin_vulnwatch_cves_id'];
        $summary = [];
        foreach (['established' => __('établi(s)', 'vulnwatch'), 'to_check' => __('à vérifier', 'vulnwatch'), 'not_evaluated' => __('non évalué(s)', 'vulnwatch')] as $st => $label) {
            if ($g['count'][$st] > 0) {
                $summary[] = $g['count'][$st] . ' ' . $label;
            }
        }
        echo "<details class='card mb-2' id='" . $id . "'" . ($open ? ' open' : '') . '>';
        echo "<summary class='card-header d-flex flex-wrap align-items-center gap-2' style='cursor:pointer;list-style:none'>";
        echo Ui::priorityBadge($g['max']);
        echo "<strong class='fs-3'>" . Ui::cveLink($c['cve_id'], (int) $c['plugin_vulnwatch_cves_id']) . '</strong>';
        if ($c['is_kev']) {
            echo Ui::badge(__('Exploitée (KEV)', 'vulnwatch'), 'bg-dark');
        }
        echo "<span class='text-muted'>" . Ui::e($c['cvss_score'] !== null ? 'CVSS ' . $c['cvss_score'] . ' · ' . Cve::severityLabel($c['severity']) : __('CVSS inconnu', 'vulnwatch')) . '</span>';
        echo Ui::epssBadge($c['epss_score'] ?? null, $c['epss_percentile'] ?? null);
        echo '<span>' . Ui::e(implode(', ', array_keys($g['software']))) . '</span>';
        echo "<span class='ms-auto'><strong>" . Ui::e(sprintf(__('%d actif(s)', 'vulnwatch'), count($g['assets']))) . '</strong> — ' . Ui::e(implode(', ', $summary))
            . ($g['fixed'] !== [] ? ' — ' . Ui::e(__('corrigé en', 'vulnwatch')) . ' ' . Ui::e(implode(', ', array_keys($g['fixed']))) : '') . '</span>';
        echo '</summary>';

        echo "<div class='card-body p-0'><div class='table-responsive'><table class='table table-sm table-hover align-middle mb-0'><thead><tr>";
        if ($canTicket) {
            echo "<th><input type='checkbox' class='form-check-input' title='Tout cocher' onclick=\"document.querySelectorAll('#" . $id . " input[name=&quot;finding_items[]&quot;]').forEach(c=>c.checked=this.checked)\"></th>";
        }
        echo '<th>' . __('Actif', 'vulnwatch') . '</th><th>' . __('Entité', 'vulnwatch') . '</th><th>' . __('Dernier inventaire', 'vulnwatch') . '</th><th>' . __('Logiciel / version', 'vulnwatch') . '</th><th>' . __('Statut', 'vulnwatch') . '</th><th>' . __('Confiance', 'vulnwatch') . '</th><th>' . __('Pourquoi', 'vulnwatch') . '</th><th>' . __('Suivi', 'vulnwatch') . '</th></tr></thead><tbody>';
        usort($g['rows'], static fn($a, $b) => [$b['priority']['score'], $b['confidence']] <=> [$a['priority']['score'], $a['confidence']]);
        // Une ligne par actif : ses différents logiciels concernés sont regroupés dedans
        $rowsByAsset = Ui::groupByAsset($g['rows']);
        $more = count($rowsByAsset) - self::MAX_ROWS;
        $rowsByAsset = array_slice($rowsByAsset, 0, self::MAX_ROWS);
        $span = array_count_values(array_map(static fn($r) => $r['itemtype'] . '|' . $r['items_id'], $rowsByAsset));
        $prev = null;
        foreach ($rowsByAsset as $r) {
            $k = $r['itemtype'] . '|' . $r['items_id'];
            $first = $k !== $prev;
            $prev = $k;
            $inv = Inventory::assetState($r['itemtype'], (int) $r['items_id'])['last_inventory_update'];
            echo '<tr' . ($first ? " style='border-top:2px solid var(--tblr-border-color-dark, #ccc)'" : '') . '>';
            if ($canTicket) {
                $ok = $r['state'] === 'active' && in_array($r['fstatus'], ['established', 'to_check'], true);
                echo '<td>' . ($ok ? "<input type='checkbox' class='form-check-input' name='finding_items[]' value='" . (int) $r['id'] . "'>" : '') . '</td>';
            }
            $reasons = json_decode((string) $r['reasons'], true) ?: [];
            $rs = $span[$k] > 1 ? " rowspan='" . $span[$k] . "'" : '';
            echo ($first ? "<td$rs>" . Ui::itemLink($r['itemtype'], (int) $r['items_id'])
                    . ($span[$k] > 1 ? "<div class='small text-muted'>" . Ui::e(sprintf(__('%d logiciels concernés', 'vulnwatch'), $span[$k])) . '</div>' : '') . '</td>'
                . "<td class='small'$rs>" . Ui::e(\Dropdown::getDropdownName('glpi_entities', (int) $r['entities_id'])) . '</td>'
                . "<td$rs>" . Ui::staleBadge($inv) . '</td>' : '')
                . '<td>' . Ui::e($r['software']) . ' <code>' . Ui::e($r['version_found']) . '</code></td>'
                . '<td>' . Ui::findingBadge($r['fstatus']) . Ui::sourceBadge($r['source'] ?? 'nvd') . '</td>'
                . '<td>' . Ui::confidence((int) $r['confidence']) . '</td>'
                . "<td class='small' title='" . Ui::e($r['rule_text']) . "'>" . Ui::e(implode(' ; ', $reasons)) . '</td>'
                . '<td>' . Ui::itemStateBadge($r['state'], (bool) $r['is_regression'])
                . ($r['tickets_id'] ? ' <a href="' . Ui::e(\Ticket::getFormURLWithID((int) $r['tickets_id'])) . '">#' . (int) $r['tickets_id'] . '</a>' : '')
                . RiskAcceptance::badge($r) . Verification::badge($r) . '</td>';
            echo '</tr>';
        }
        echo '</tbody></table></div>';
        if ($more > 0) {
            echo "<div class='card-footer small'><a href='" . Ui::e(Menu::url('cve.php', ['id' => (int) $c['plugin_vulnwatch_cves_id']])) . "'>"
                . Ui::e(sprintf(__('%d ligne(s) de plus : voir tous les actifs de cette CVE', 'vulnwatch'), $more)) . ' →</a></div>';
        }
        echo '</div></details>';
    }
}
