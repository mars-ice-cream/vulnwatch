<?php

use GlpiPlugin\Vulnwatch\Alert;
use GlpiPlugin\Vulnwatch\CveView;
use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Report;
use GlpiPlugin\Vulnwatch\Ui;

/** @var DBmysql $DB */
global $DB;
Session::checkRight(Menu::$rightname, READ);
Ui::header(__('Vulnérabilités', 'vulnwatch'), 'dashboard');

$counts = Report::countsByEntity();
$tot = ['established' => 0, 'to_check' => 0, 'not_evaluated' => 0, 'fixed' => 0, 'unverified' => 0, 'regressions' => 0, 'accepted' => 0];
foreach ($counts as $c) {
    foreach ($tot as $k => $_) {
        $tot[$k] += $c[$k];
    }
}
$cov = Report::coverage();

// État des sources (flux visibles dans le périmètre)
$feeds = iterator_to_array($DB->request(['FROM' => 'glpi_plugin_vulnwatch_feeds', 'WHERE' => [getEntitiesRestrictCriteria('glpi_plugin_vulnwatch_feeds', '', '', true)]]), false);
$feedErrors = array_filter($feeds, static fn($f) => $f['is_active'] && $f['last_status'] === 'error');
$nvd = [];
foreach ($DB->request(['SELECT' => ['nvd_status', 'COUNT' => 'id AS n'], 'FROM' => 'glpi_plugin_vulnwatch_cves', 'GROUPBY' => 'nvd_status']) as $r) {
    $nvd[$r['nvd_status']] = (int) $r['n'];
}
$toReview = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_bulletins AS b',
    'INNER JOIN' => ['glpi_plugin_vulnwatch_feeds AS fe' => ['ON' => ['b' => 'plugin_vulnwatch_feeds_id', 'fe' => 'id']]],
    'WHERE' => ['b.review_status' => 'to_review', getEntitiesRestrictCriteria('fe', '', '', true)]])->current()['c'];

echo "<div class='container-fluid'>";
echo "<div class='row mt-2'>";
echo Ui::card('Correspondances établies', (string) $tot['established'], 'rattachements actifs', 'border-danger');
echo Ui::card('À vérifier', (string) $tot['to_check'], 'produit probable ou donnée manquante', 'border-warning');
echo Ui::card('Corrigées (observées)', (string) $tot['fixed'], $tot['unverified'] . ' disparition(s) non confirmée(s)');
echo Ui::card('Régressions', (string) $tot['regressions'], 'version vulnérable réapparue');
echo '</div>';

$recent = Alert::recent(8);
echo "<div class='row'>";
echo Ui::card('Risques acceptés', (string) $tot['accepted'], "<a href='" . Ui::e(Menu::url('exception.php')) . "'>motif, échéance et validateur tracés</a>");
echo "<div class='col-lg-9 mb-3'><div class='card'><div class='card-body py-2'><div class='subheader mb-1'>Dernières alertes</div>";
if ($recent === []) {
    echo "<span class='small text-muted'>Aucune alerte pour l'instant (nouvelle P1, entrée KEV, régression, acceptation échue).</span>";
}
foreach ($recent as $a) {
    echo "<div class='small'>" . Ui::e(Html::convDateTime($a['date_creation'])) . ' — ' . Ui::badge(GlpiPlugin\Vulnwatch\Alert::EVENTS[$a['type']] ?? $a['type'], $a['type'] === 'new_p1' || $a['type'] === 'kev_added' ? 'bg-danger' : 'bg-secondary')
        . ' ' . ($a['cve_id'] ? Ui::cveLink($a['cve_id'], (int) $a['plugin_vulnwatch_cves_id']) : '') . ' ' . ($a['itemtype'] ? Ui::itemLink($a['itemtype'], (int) $a['items_id']) : '') . ' · ' . Ui::e($a['summary']) . '</div>';
}
echo '</div></div></div></div>';

echo "<div class='row'>";
$evaluable = $cov['installed'] - $cov['without_data'];
$covPct = $evaluable > 0 ? round(100 * $cov['mapped'] / $evaluable) : 0;
echo Ui::card('Couverture logicielle', $covPct . ' %', Ui::e(sprintf('%d version(s) installée(s) : %d rapprochée(s), %d sans produit reconnu, %d sans données publiques (pilotes, KB, runtimes…), %d sans version exploitable',
    $cov['installed'], $cov['mapped'], $cov['unmapped'], $cov['without_data'], $cov['no_version'])) . " — <a href='" . Ui::e(Menu::url('mapping.php', ['status' => 'unmapped'])) . "'>non reconnus</a>");
echo Ui::card('Inventaires anciens', (string) $cov['stale_assets'], Ui::e(sprintf('sur %d actif(s) ; %d jamais inventorié(s) par agent ; seuil %d j', $cov['assets'], $cov['never_inventoried'], Config::getInt('stale_days'))));
echo Ui::card('Veille à vérifier', (string) $toReview, "<a href='" . Ui::e(Menu::url('review.php')) . "'>bulletins sans CVE ou incomplets</a>");
$srcSub = sprintf('%d flux, %d en erreur · NVD : %d enrichie(s), %d en attente, %d erreur(s)', count($feeds), count($feedErrors), $nvd['ok'] ?? 0, $nvd['pending'] ?? 0, $nvd['error'] ?? 0);
$cve5 = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_criteria', 'WHERE' => ['source' => ['cve5-adp', 'cve5-cna']]])->current()['c'];
$distroAdv = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_distroadvisories'])->current()['c'];
$msrc = count(iterator_to_array($DB->request(['SELECT' => 'plugin_vulnwatch_cves_id', 'DISTINCT' => true, 'FROM' => 'glpi_plugin_vulnwatch_msrcfixes']), false));
$epss = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['NOT' => ['epss_score' => null]]])->current()['c'];
$srcSub .= sprintf(' · CVE.org : %d critère(s) en attendant la NVD · %d avis de distribution · Microsoft : %d CVE Windows · EPSS : %d CVE', $cve5, $distroAdv, $msrc, $epss);
foreach (['kev_last_error' => 'KEV', 'epss_last_error' => 'EPSS'] as $k => $l) {
    if (Config::get($k) !== '') {
        $srcSub .= ' · ' . $l . ' en erreur';
    }
}
echo Ui::card('Sources', count($feedErrors) + ($nvd['error'] ?? 0) > 0 ? 'Attention' : 'OK', Ui::e($srcSub), count($feedErrors) > 0 ? 'border-danger' : '');
echo '</div>';

if ($feedErrors !== []) {
    echo "<div class='alert alert-danger'>" . __('Flux en erreur (les alertes existantes sont conservées, rien ne passe à « Corrigé » à cause d\'une source indisponible) :', 'vulnwatch') . '<ul>';
    foreach ($feedErrors as $f) {
        echo '<li>' . Ui::e($f['name'] . ' — ' . $f['last_error_date'] . ' : ' . $f['last_error']) . '</li>';
    }
    echo '</ul></div>';
}

// Vue par entité
echo '<h3>' . __('Par entité', 'vulnwatch') . "</h3><table class='table table-sm'><thead><tr><th>Entité</th><th>Établies</th><th>À vérifier</th><th>Non évaluées</th><th>Corrigées</th><th>Non confirmées</th><th>Régressions</th><th>Risques acceptés</th></tr></thead><tbody>";
foreach ($counts as $e => $c) {
    echo '<tr><td>' . Ui::e(Dropdown::getDropdownName('glpi_entities', $e)) . '</td><td>' . $c['established'] . '</td><td>' . $c['to_check'] . '</td><td>' . $c['not_evaluated']
        . '</td><td>' . $c['fixed'] . '</td><td>' . $c['unverified'] . '</td><td>' . $c['regressions'] . '</td><td>' . $c['accepted'] . '</td></tr>';
}
if ($counts === []) {
    echo "<tr><td colspan='8' class='text-muted'>" . __('Aucun résultat dans votre périmètre. Vérifiez la couverture ci-dessus avant de conclure.', 'vulnwatch') . '</td></tr>';
}
echo '</tbody></table>';

// Priorités : une entrée par CVE, les actifs à l'intérieur
$top = Report::items(['i.state' => ['active', 'unverified'], 'f.status' => ['established', 'to_check']], 5000);
echo '<h3>' . __('CVE à traiter en priorité', 'vulnwatch') . '</h3>';
echo "<p class='small text-muted'>" . __('Priorité = gravité + exploitation connue (KEV) + probabilité d\'exploitation (EPSS) + criticité + exposition (détail au survol). La confiance mesure la fiabilité de la détection, séparément.', 'vulnwatch') . '</p>';
CveView::render($top, Session::haveRight(Menu::$rightname, CREATE) && Session::haveRight('ticket', CREATE), 3, 15);
echo '</div>';
Html::footer();
