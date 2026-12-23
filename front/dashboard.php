<?php

use GlpiPlugin\Vulnwatch\Alert;
use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Report;
use GlpiPlugin\Vulnwatch\Ui;

/**
 * Tableau de bord : répondre d'abord à « que dois-je traiter maintenant ? ».
 * 1. quatre tuiles cliquables (P1, exploitées, à vérifier, régressions) ;
 * 2. les CVE à traiter, une ligne chacune ;
 * 3. sur le côté : dernières alertes, clients, santé de la veille (détails repliés).
 */

/** @var DBmysql $DB */
global $DB;
Session::checkRight(Menu::$rightname, READ);
Ui::header(__('Vulnérabilités', 'vulnwatch'), 'dashboard');

// Alertes ouvertes, hors risques acceptés : agrégats SQL (rapide même sur un gros parc)
$d = Report::dashboard(12);
// Nom court de l'entité (dernier niveau de l'arborescence)
$short = static fn(int $e) => trim((string) preg_replace('/^.*>\s*/', '', Dropdown::getDropdownName('glpi_entities', $e)));
$fixed30 = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
    'WHERE' => ['i.state' => 'fixed', 'i.date_fixed' => ['>=', date('Y-m-d H:i:s', strtotime('-30 days'))], Ui::entityCriteria('i')]])->current()['c'];
$counts = Report::countsByEntity();
$accepted = array_sum(array_column($counts, 'accepted'));

echo "<div class='container-fluid vw-dash'>";
echo '<style>
.vw-dash .vw-kpi{display:block;text-decoration:none;color:inherit;border-left:4px solid var(--vw-c);transition:box-shadow .15s}
.vw-dash .vw-kpi:hover{box-shadow:0 2px 8px rgba(0,0,0,.12)}
.vw-dash .vw-kpi .vw-n{font-size:2rem;font-weight:700;line-height:1;color:var(--vw-c)}
.vw-dash .vw-kpi.vw-zero .vw-n{color:var(--tblr-muted,#999)}
.vw-dash .vw-row{display:flex;align-items:center;gap:.5rem;padding:.45rem .75rem;border-bottom:1px solid var(--tblr-border-color,#e6e7e9);text-decoration:none;color:inherit}
.vw-dash .vw-row:hover{background:var(--tblr-bg-surface-secondary,#f6f8fb)}
.vw-dash .vw-row:last-child{border-bottom:0}
.vw-dash .flex-none{flex:none}
.vw-dash .vw-dot{width:.55rem;height:.55rem;border-radius:50%;display:inline-block;flex:none}
.vw-dash details>summary{cursor:pointer;list-style:none}
.vw-dash details>summary::-webkit-details-marker{display:none}
</style>';

// 1. Tuiles
$kpi = static function (string $label, int $n, string $sub, string $color, string $icon, string $url): string {
    return "<div class='col-6 col-lg-3 mb-3'><a class='card card-body vw-kpi" . ($n === 0 ? ' vw-zero' : '') . "' style='--vw-c:" . $color . "' href='" . Ui::e($url) . "'>"
        . "<div class='d-flex justify-content-between align-items-start'><div class='text-muted small fw-bold text-uppercase'>" . Ui::e($label) . "</div><i class='" . $icon . " fs-2' style='color:" . $color . "'></i></div>"
        . "<div class='vw-n my-1'>" . $n . "</div><div class='small text-muted'>" . $sub . '</div></a></div>';
};
echo "<div class='row mt-2'>";
echo $kpi(__('Priorité P1', 'vulnwatch'), $d['p1'], Ui::e(sprintf(__('%d actif(s) à corriger en premier', 'vulnwatch'), $d['p1_assets'])), '#d63939', 'ti ti-flame', Menu::url('cve.php', ['level' => 'P1']));
echo $kpi(__('Exploitées', 'vulnwatch'), $d['kev_cves'], Ui::e(__('CVE du catalogue CISA KEV sur votre parc', 'vulnwatch')), '#1d273b', 'ti ti-skull', Menu::url('cve.php', ['kev' => 1]));
echo $kpi(__('À vérifier', 'vulnwatch'), $d['to_check'], Ui::e(__('détection incertaine, à confirmer', 'vulnwatch'))
    . ($d['hints'] > 0 ? '<br>' . Ui::e(sprintf(__('+ %d indice(s) par le nom (CISA KEV), en P4', 'vulnwatch'), $d['hints'])) : '')
    . ($d['not_evaluated'] > 0 ? '<br>' . Ui::e(sprintf(__('+ %d non évalué(s), hors alertes (version inconnue ou non comparable)', 'vulnwatch'), $d['not_evaluated'])) : ''), '#f59f00', 'ti ti-help-circle', Menu::url('cve.php', ['st' => 'to_check']));
echo $kpi(__('Régressions', 'vulnwatch'), $d['regressions'], Ui::e(__('vulnérabilité revenue après correction', 'vulnwatch')), '#ae3ec9', 'ti ti-arrow-back-up', Menu::url('cve.php', ['reg' => 1]));
echo '</div>';
$eolAssets = \GlpiPlugin\Vulnwatch\Eol::eolAssetCount();
if ($eolAssets > 0) {
    echo "<div class='small mb-1'><i class='ti ti-hourglass-empty text-danger'></i> <a href='" . Ui::e(Menu::url('eol.php')) . "'>"
        . Ui::e(sprintf(__('%d actif(s) avec un système ou un logiciel en fin de vie (plus de correctifs de sécurité)', 'vulnwatch'), $eolAssets)) . '</a></div>';
}
echo "<div class='small text-muted mb-3'><i class='ti ti-circle-check text-success'></i> " . Ui::e(sprintf(__('%d correction(s) constatée(s) ces 30 derniers jours', 'vulnwatch'), $fixed30))
    . ($accepted > 0 ? " · <a href='" . Ui::e(Menu::url('exception.php')) . "'>" . Ui::e(sprintf(__('%d risque(s) accepté(s)', 'vulnwatch'), $accepted)) . '</a>' : '')
    . " · <a href='" . Ui::e(Menu::url('stats.php')) . "'>" . __('Indicateurs', 'vulnwatch') . '</a></div>';

echo "<div class='row'>";

// 2. CVE à traiter : une ligne par CVE
echo "<div class='col-xl-8 mb-3'><div class='card'><div class='card-header'><h3 class='card-title'>" . __('À traiter en priorité', 'vulnwatch') . '</h3>'
    . "<a class='ms-auto small' href='" . Ui::e(Menu::url('cve.php')) . "'>" . __('Toutes les CVE', 'vulnwatch') . ' →</a></div>';
$groups = $d['groups'];
foreach ($groups as $g) {
    $c = $g['cve'];
    $clients = array_keys($g['entities']);
    $state = $g['count']['established'] > 0 ? '' : ' ' . Ui::badge(__('à vérifier', 'vulnwatch'), 'bg-warning text-dark');
    echo "<a class='vw-row' href='" . Ui::e(Menu::url('cve.php', ['id' => (int) $c['plugin_vulnwatch_cves_id']])) . "'>"
        . "<span class='flex-none'>" . Ui::priorityBadge($g['max']) . '</span>'
        . "<div class='flex-fill' style='min-width:0'><div class='text-truncate'><strong>" . Ui::e($c['cve_id']) . '</strong>'
        . ($c['is_kev'] ? ' ' . Ui::badge(__('exploitée', 'vulnwatch'), 'bg-dark') : '') . ' ' . Ui::epssBadge($c['epss_score'] ?? null, $c['epss_percentile'] ?? null) . $state
        . "</div><div class='small text-muted text-truncate'>" . Ui::e(implode(', ', array_slice(array_keys($g['software']), 0, 3))) . '</div></div>'
        . "<div class='text-end small text-nowrap text-truncate flex-none' style='max-width:40%'><strong>" . (int) $g['assets'] . ' actif(s)</strong><div class=\'text-muted\'>'
        . Ui::e(count($clients) === 1 ? $short((int) reset($clients)) : sprintf(__('%d entités', 'vulnwatch'), count($clients))) . '</div></div>'
        . "<i class='ti ti-chevron-right text-muted'></i></a>";
}
if ($groups === []) {
    echo "<div class='card-body text-center text-muted py-5'><i class='ti ti-shield-check fs-1 text-success'></i><div class='mt-2'>"
        . __('Rien à traiter dans votre périmètre.', 'vulnwatch') . '</div><div class="small">' . __('Vérifiez la couverture de la veille ci-contre : une absence d\'alerte ne prouve pas une absence de vulnérabilité.', 'vulnwatch') . '</div></div>';
} elseif ($d['total_groups'] > 12) {
    echo "<a class='vw-row justify-content-center small' href='" . Ui::e(Menu::url('cve.php')) . "'>" . Ui::e(sprintf(__('Voir les %d autres CVE', 'vulnwatch'), $d['total_groups'] - 12)) . '</a>';
}
echo '</div></div>';

// 3. Colonne de droite
echo "<div class='col-xl-4'>";

// Dernières alertes
$recent = Alert::recent(5);
$icons = ['new_p1' => ['ti ti-flame', '#d63939'], 'kev_added' => ['ti ti-skull', '#1d273b'], 'regression' => ['ti ti-arrow-back-up', '#ae3ec9'], 'exception_expired' => ['ti ti-clock-exclamation', '#f59f00']];
echo "<div class='card mb-3'><div class='card-header'><h3 class='card-title'>" . __('Dernières alertes', 'vulnwatch') . '</h3></div>';
foreach ($recent as $a) {
    [$ic, $col] = $icons[$a['type']] ?? ['ti ti-bell', '#666'];
    echo "<a class='vw-row' href='" . Ui::e(Menu::url('cve.php', ['id' => (int) $a['plugin_vulnwatch_cves_id']])) . "'><i class='" . $ic . "' style='color:" . $col . "'></i>"
        . "<div class='flex-fill text-truncate small'><strong>" . Ui::e(Alert::events()[$a['type']] ?? $a['type']) . '</strong><div class="text-muted text-truncate">'
        . Ui::e(trim(($a['cve_id'] ?? '') . ' · ' . ($a['itemtype'] ? GlpiPlugin\Vulnwatch\Inventory::assetState($a['itemtype'], (int) $a['items_id'])['name'] : ''), ' ·')) . '</div></div>'
        . "<span class='small text-muted text-nowrap'>" . Ui::e(Html::convDate(substr((string) $a['date_creation'], 0, 10))) . '</span></a>';
}
if ($recent === []) {
    echo "<div class='card-body small text-muted'>" . __('Aucune alerte pour l\'instant.', 'vulnwatch') . '</div>';
}
echo '</div>';

// Par client
$byClient = $d['by_entity'];
uasort($byClient, static fn($a, $b) => [$b['p1'], $b['open']] <=> [$a['p1'], $a['open']]);
if (count($byClient) > 1) {
    echo "<div class='card mb-3'><div class='card-header'><h3 class='card-title'>" . __('Par entité', 'vulnwatch') . '</h3></div>';
    foreach (array_slice($byClient, 0, 8, true) as $e => $c) {
        echo "<a class='vw-row small' href='" . Ui::e(Menu::url('cve.php', ['ent' => $e])) . "'><div class='flex-fill text-truncate'>" . Ui::e($short($e)) . '</div>'
            . ($c['p1'] > 0 ? Ui::badge($c['p1'] . ' P1', 'bg-danger') : '') . "<span class='text-muted text-nowrap'>" . $c['open'] . ' ouverte(s)</span></a>';
    }
    echo '</div>';
}

// Santé de la veille : un résumé, le détail replié
$cov = Report::coverageCached();
$evaluable = $cov['installed'] - $cov['without_data'];
$covPct = $evaluable > 0 ? (int) round(100 * $cov['mapped'] / $evaluable) : 0;
$feeds = iterator_to_array($DB->request(['FROM' => 'glpi_plugin_vulnwatch_feeds', 'WHERE' => ['is_active' => 1, getEntitiesRestrictCriteria('glpi_plugin_vulnwatch_feeds', '', '', true)]]), false);
$feedErrors = array_filter($feeds, static fn($f) => $f['last_status'] === 'error');
$nvdErr = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['nvd_status' => 'error']])->current()['c'];
$srcErrors = array_filter(['KEV' => Config::get('kev_last_error'), 'EPSS' => Config::get('epss_last_error')]);
$toReview = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_bulletins AS b',
    'INNER JOIN' => ['glpi_plugin_vulnwatch_feeds AS fe' => ['ON' => ['b' => 'plugin_vulnwatch_feeds_id', 'fe' => 'id']]],
    'WHERE' => ['b.review_status' => 'to_review', getEntitiesRestrictCriteria('fe', '', '', true)]])->current()['c'];
$problems = count($feedErrors) + ($nvdErr > 0 ? 1 : 0) + count($srcErrors);
$dot = static fn(bool $ok, bool $warn = false) => "<span class='vw-dot' style='background:" . ($ok ? '#2fb344' : ($warn ? '#f59f00' : '#d63939')) . "'></span>";

echo "<div class='card mb-3'><div class='card-header'><h3 class='card-title'>" . __('Santé de la veille', 'vulnwatch') . '</h3></div>';
echo "<div class='card-body py-2'>";
echo "<div class='d-flex justify-content-between small'><span>" . __('Couverture des logiciels', 'vulnwatch') . "</span><strong>" . $covPct . ' %</strong></div>'
    . "<div class='progress progress-sm my-1'><div class='progress-bar " . ($covPct >= 80 ? 'bg-success' : ($covPct >= 50 ? 'bg-warning' : 'bg-danger')) . "' style='width:" . $covPct . "%'></div></div>"
    . "<div class='small text-muted mb-2'>" . Ui::e(sprintf(__('%d reconnus sur %d évaluables', 'vulnwatch'), $cov['mapped'], $evaluable))
 . ($cov['unmapped'] > 0 && Session::haveRight('plugin_vulnwatch_config', READ) ? " · <a href='" . Ui::e(Menu::url('mapping.php', ['status' => 'unmapped'])) . "'>" . Ui::e(sprintf(__('%d non reconnu(s)', 'vulnwatch'), $cov['unmapped'])) . '</a>' : '') . '</div>';
echo "<div class='small'>" . $dot($problems === 0) . ' ' . ($problems === 0 ? __('Sources à jour', 'vulnwatch') : Ui::e(sprintf(__('%d source(s) en erreur', 'vulnwatch'), $problems))) . '</div>';
echo "<div class='small'>" . $dot($cov['stale_assets'] === 0, true) . ' ' . Ui::e(sprintf(__('%1$d actif(s) sur %2$d à l\'inventaire ancien (plus de %3$d j, %4$d %%) : autant d\'angles morts', 'vulnwatch'), $cov['stale_assets'], $cov['assets'], Config::getInt('stale_days'), $cov['assets'] > 0 ? (int) round(100 * $cov['stale_assets'] / $cov['assets']) : 0)) . '</div>';
echo "<div class='small'>" . $dot($toReview === 0, true) . " <a href='" . Ui::e(Menu::url('review.php')) . "'>" . Ui::e(sprintf(__('%d bulletin(s) de veille à relire', 'vulnwatch'), $toReview)) . '</a></div>';
if ($problems > 0) {
    echo "<details class='mt-2'><summary class='small text-danger'>" . __('Voir les erreurs', 'vulnwatch') . " ▾</summary><ul class='small mt-1 mb-0 ps-3'>";
    foreach ($feedErrors as $f) {
        echo '<li>' . Ui::e($f['name']) . ' : ' . Ui::e(mb_strimwidth((string) $f['last_error'], 0, 90, '…')) . '</li>';
    }
    if ($nvdErr > 0) {
        echo '<li>' . Ui::e(sprintf(__('NVD : %d CVE en erreur', 'vulnwatch'), $nvdErr)) . '</li>';
    }
    foreach ($srcErrors as $l => $err) {
        echo '<li>' . Ui::e($l . ' : ' . mb_strimwidth($err, 0, 90, '…')) . '</li>';
    }
    echo "</ul><div class='small text-muted mt-1'>" . __('Une source en panne ne fait jamais passer une alerte à « Corrigé ».', 'vulnwatch') . '</div></details>';
}
echo '</div></div>';

echo '</div></div></div>';
Html::footer();
