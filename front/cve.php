<?php

use GlpiPlugin\Vulnwatch\AssetTab;
use GlpiPlugin\Vulnwatch\Cve;
use GlpiPlugin\Vulnwatch\CveView;
use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Report;
use GlpiPlugin\Vulnwatch\Ui;

/** @var DBmysql $DB */
global $DB;
Session::checkRight(Menu::$rightname, READ);
Ui::header(__('Par CVE', 'vulnwatch'), 'cve');
$canTicket = Session::haveRight(Menu::$rightname, CREATE) && Session::haveRight('ticket', CREATE);
$feedScope = getEntitiesRestrictCriteria('fe', '', '', true);

$id = (int) ($_GET['id'] ?? 0);
if ($id > 0 && ($cve = Cve::getById($id))) {
    echo "<div class='container-fluid'><h2>" . Ui::e($cve['cve_id']) . ' ' . ($cve['is_kev'] ? Ui::badge(__('Exploitation connue (CISA KEV)', 'vulnwatch'), 'bg-dark') : '') . '</h2>';
    echo '<p>' . Ui::e($cve['description'] ?: '(description non encore récupérée)') . '</p>';
    echo "<table class='table table-sm w-auto'><tr><th>CVSS</th><td>" . Ui::e($cve['cvss_score'] !== null ? $cve['cvss_score'] . ' (v' . $cve['cvss_version'] . ', ' . Cve::severityLabel($cve['severity']) . ') ' . $cve['cvss_vector'] : 'inconnu') . '</td></tr>'
        . '<tr><th>NVD</th><td>' . Ui::e($cve['nvd_status'] . ($cve['nvd_error'] ? ' — ' . $cve['nvd_error'] : '') . ($cve['nvd_fetched_at'] ? ' (récupéré le ' . $cve['nvd_fetched_at'] . ')' : '')) . " — <a target='_blank' rel='noopener noreferrer' href='https://nvd.nist.gov/vuln/detail/" . Ui::e(rawurlencode($cve['cve_id'])) . "'>" . __('fiche NVD', 'vulnwatch') . "</a></td></tr>"
        . '<tr><th>EPSS</th><td>' . ($cve['epss_score'] !== null ? Ui::epssBadge($cve['epss_score'], $cve['epss_percentile']) . ' ' . Ui::e(sprintf(__('%.2f %% de probabilité d\'exploitation dans les 30 jours%s (FIRST, %s)', 'vulnwatch'),
            (float) $cve['epss_score'] * 100, $cve['epss_percentile'] !== null ? ', centile ' . (int) floor((float) $cve['epss_percentile'] * 100) : '', $cve['epss_date'] ?? '?')) : '<span class="text-muted">' . __('non disponible', 'vulnwatch') . '</span>') . '</td></tr>'
        . '<tr><th>CVE.org</th><td>' . Ui::e($cve['cve5_status'] . ($cve['cve5_error'] ? ' — ' . $cve['cve5_error'] : '') . ($cve['cvss_source'] ? ' · CVSS fourni par ' . $cve['cvss_source'] : ''))
        . " — <a target='_blank' rel='noopener noreferrer' href='https://www.cve.org/CVERecord?id=" . Ui::e(rawurlencode($cve['cve_id'])) . "'>" . __('fiche CVE.org', 'vulnwatch') . "</a></td></tr>"
        . ($cve['is_kev'] ? '<tr><th>KEV</th><td>' . Ui::e('ajoutée le ' . $cve['kev_date_added'] . ', échéance CISA ' . $cve['kev_due_date'] . ', rançongiciel : ' . $cve['kev_ransomware']) . '</td></tr>' : '')
        . '<tr><th>' . __('Origine', 'vulnwatch') . '</th><td>' . Ui::e($cve['origin']) . '</td></tr></table>';

    echo '<h3>' . __('Bulletins et sources', 'vulnwatch') . '</h3><ul>';
    $nb = 0;
    foreach ($DB->request(['SELECT' => ['b.title', 'b.link', 'b.date_published', 'fe.name AS feed'], 'FROM' => 'glpi_plugin_vulnwatch_cves_bulletins AS cb',
        'INNER JOIN' => ['glpi_plugin_vulnwatch_bulletins AS b' => ['ON' => ['cb' => 'plugin_vulnwatch_bulletins_id', 'b' => 'id']],
            'glpi_plugin_vulnwatch_feeds AS fe' => ['ON' => ['b' => 'plugin_vulnwatch_feeds_id', 'fe' => 'id']]],
        'WHERE' => ['cb.plugin_vulnwatch_cves_id' => $id, $feedScope], 'ORDER' => 'b.date_published DESC']) as $b) {
        $nb++;
        echo '<li>' . Ui::e($b['feed']) . ' — ' . ($b['link'] ? "<a target='_blank' rel='noopener noreferrer' href='" . Ui::e($b['link']) . "'>" . Ui::e($b['title']) . '</a>' : Ui::e($b['title'])) . ' <span class="small text-muted">' . Ui::e($b['date_published']) . '</span></li>';
    }
    echo ($nb === 0 ? '<li class="text-muted">' . __('Aucun bulletin de vos flux ne cite cette CVE.', 'vulnwatch') . '</li>' : '') . '</ul>';

    echo '<h3>' . __('Critères d\'applicabilité (source)', 'vulnwatch') . "</h3><ul class='small'>";
    foreach ($DB->request(['FROM' => 'glpi_plugin_vulnwatch_criteria', 'WHERE' => ['plugin_vulnwatch_cves_id' => $id]]) as $c) {
        echo '<li><code>' . Ui::e(GlpiPlugin\Vulnwatch\Matching\Evaluator::describeRule($c)) . '</code>' . ($c['conditions'] ? '<br>' . Ui::e('Conditions : ' . $c['conditions']) : '') . '</li>';
    }
    echo '</ul>';

    $adv = iterator_to_array($DB->request(['FROM' => 'glpi_plugin_vulnwatch_distroadvisories', 'WHERE' => ['plugin_vulnwatch_cves_id' => $id], 'ORDER' => ['distro', 'release', 'package']]), false);
    if ($adv !== [] || $cve['distro_status'] !== 'pending') {
        echo '<h3>' . __('Avis des distributions présentes dans le parc', 'vulnwatch') . "</h3><table class='table table-sm w-auto small'><thead><tr><th>" . __('Distribution', 'vulnwatch') . "</th><th>" . __('Paquet source', 'vulnwatch') . "</th><th>" . __('État', 'vulnwatch') . "</th><th>" . __('Corrigé en', 'vulnwatch') . "</th><th>" . __('Avis', 'vulnwatch') . "</th></tr></thead><tbody>";
        $st = ['fixed' => ['corrigé', 'bg-success'], 'affected' => ['vulnérable, pas de correctif', 'bg-danger'], 'not_affected' => ['non concerné', 'bg-secondary'], 'wont_fix' => ['ne sera pas corrigé', 'bg-dark']];
        foreach ($adv as $a) {
            echo '<tr><td>' . Ui::e((GlpiPlugin\Vulnwatch\Matching\Distro::LABELS[$a['distro']] ?? $a['distro']) . ' ' . $a['release']) . '</td><td><code>' . Ui::e($a['package']) . '</code></td><td>'
                . Ui::badge(...($st[$a['status']] ?? [$a['status'], 'bg-light text-dark'])) . '</td><td><code>' . Ui::e($a['fixed_version']) . '</code></td><td>'
                . ($a['url'] ? "<a target='_blank' rel='noopener noreferrer' href='" . Ui::e($a['url']) . "'>" . Ui::e($a['advisory'] ?: 'avis') . '</a>' : Ui::e($a['advisory'])) . '</td></tr>';
        }
        if ($adv === []) {
            echo "<tr><td colspan='5' class='text-muted'>" . Ui::e($cve['distro_status'] === 'error' ? 'Erreur : ' . $cve['distro_error'] : 'Aucun avis publié pour les distributions de votre parc.') . '</td></tr>';
        }
        echo '</tbody></table>';
    }

    $ms = iterator_to_array($DB->request(['FROM' => 'glpi_plugin_vulnwatch_msrcfixes', 'WHERE' => ['plugin_vulnwatch_cves_id' => $id], 'ORDER' => ['family', 'base_build', 'arch']]), false);
    if ($ms !== [] || ($cve['msrc_status'] ?? 'pending') !== 'pending') {
        echo '<h3>' . __('Correctifs Windows (bulletin Microsoft)', 'vulnwatch') . "</h3><table class='table table-sm w-auto small'><thead><tr><th>" . __('Version de Windows', 'vulnwatch') . "</th><th>" . __('Corrigé dans le build', 'vulnwatch') . "</th><th>" . __('Correctif', 'vulnwatch') . "</th></tr></thead><tbody>";
        foreach ($ms as $m) {
            echo '<tr><td>' . Ui::e($m['product']) . '</td><td><code>' . Ui::e($m['fixed_build']) . '</code></td><td>'
                . ($m['url'] ? "<a target='_blank' rel='noopener noreferrer' href='" . Ui::e($m['url']) . "'>" . Ui::e($m['kb'] ? 'KB' . $m['kb'] : 'mise à jour') . '</a>' : Ui::e($m['kb'] ? 'KB' . $m['kb'] : '')) . '</td></tr>';
        }
        if ($ms === []) {
            echo "<tr><td colspan='3' class='text-muted'>" . Ui::e(($cve['msrc_status'] ?? '') === 'error' ? 'Erreur : ' . $cve['msrc_error'] : 'Aucun correctif Windows publié par Microsoft pour cette CVE.') . '</td></tr>';
        }
        echo '</tbody></table>';
    }

    // Actifs dont une version de logiciel porte cette CVE (en tête ou parmi les autres CVE de la version)
    $rows = Report::items(Report::cveCriteria($id));
    $nAssets = Ui::assetCount($rows);
    echo '<h3>' . __('Actifs concernés', 'vulnwatch') . ' (' . $nAssets . ')' . ($nAssets !== count($rows) ? " <span class='fs-5 text-muted'>" . Ui::e(sprintf(__('%d logiciels', 'vulnwatch'), count($rows))) . '</span>' : '') . '</h3>';
    AssetTab::findingsTable($rows, $canTicket, false, true);
    echo '</div>';
    Html::footer();
    return;
}

// Liste : une entrée par CVE, et dedans tous les actifs concernés
$q = strtoupper(trim((string) ($_GET['q'] ?? '')));
$kevOnly = !empty($_GET['kev']);
$withNotEvaluated = !empty($_GET['ne']);
echo "<div class='container-fluid'><form method='get' class='d-flex flex-wrap gap-3 align-items-center my-2'>"
    . "<input class='form-control w-auto' name='q' placeholder='CVE-2024-…' value='" . Ui::e($q) . "'>"
    . "<label class='form-check'><input class='form-check-input' type='checkbox' name='kev' value='1'" . ($kevOnly ? ' checked' : '') . "> " . __('Exploitées (KEV) seulement', 'vulnwatch') . "</label>"
    . "<label class='form-check'><input class='form-check-input' type='checkbox' name='ne' value='1'" . ($withNotEvaluated ? ' checked' : '') . "> " . __('Inclure les « non évalués »', 'vulnwatch') . "</label>"
    . "<button class='btn btn-secondary'>Filtrer</button></form>";

$where = ['i.state' => ['active', 'unverified'], 'f.status' => $withNotEvaluated ? ['established', 'to_check', 'not_evaluated'] : ['established', 'to_check']];
if ($kevOnly) {
    $where['c.is_kev'] = 1;
}
if ($q !== '') {
    // Recherche d'une CVE : la ligne la contient en tête ou parmi les autres CVE de la version
    $pks = array_column(iterator_to_array($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => ['LIKE', '%' . $q . '%']], 'LIMIT' => 50]), false), 'id');
    $where[] = $pks === [] ? ['i.id' => 0] : ['OR' => array_map(static fn($pk) => Report::cveCriteria((int) $pk), $pks)];
}
// Filtres posés par les tuiles du tableau de bord
$level = in_array($_GET['level'] ?? '', ['P1', 'P2', 'P3', 'P4'], true) ? $_GET['level'] : '';
if (in_array($_GET['st'] ?? '', ['established', 'to_check'], true)) {
    $where['f.status'] = $_GET['st'];
}
if (!empty($_GET['reg'])) {
    $where['i.is_regression'] = 1;
    $where['i.state'] = 'active';
}
if ((int) ($_GET['ent'] ?? -1) >= 0 && isset($_GET['ent'])) {
    $where['i.entities_id'] = (int) $_GET['ent'];
}
$rows = Report::items($where, 20000);
if (count($rows) >= 20000) {
    echo "<div class='alert alert-warning small'>" . __('Plus de 20 000 lignes : seules 20 000 lignes sont prises en compte. Filtrez par entité ou par priorité pour voir le reste.', 'vulnwatch') . '</div>';
}
if ($level !== '') {
    $rows = array_values(array_filter($rows, static fn($r) => $r['priority']['level'] === $level && $r['fstatus'] === 'established'));
}
$active = array_filter(['Priorité ' . $level => $level !== '', 'Établies' => ($_GET['st'] ?? '') === 'established', 'À vérifier' => ($_GET['st'] ?? '') === 'to_check',
    'Régressions' => !empty($_GET['reg']), 'Entité : ' . (isset($_GET['ent']) ? Dropdown::getDropdownName('glpi_entities', (int) $_GET['ent']) : '') => isset($_GET['ent'])]);
if ($active !== []) {
    echo "<div class='mb-2'>" . implode(' ', array_map(static fn($l) => Ui::badge($l, 'bg-blue-lt text-dark'), array_keys($active)))
        . " <a class='small ms-2' href='" . Ui::e(Menu::url('cve.php')) . "'>" . __('Retirer les filtres', 'vulnwatch') . '</a></div>';
}
CveView::render($rows, $canTicket, 1);

// CVE suivies (citées par vos flux) sans actif concerné : utile pour la veille
$affected = [];
foreach ($DB->request(['SELECT' => ['cve_list'], 'DISTINCT' => true, 'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
    'WHERE' => ['i.state' => ['active', 'unverified'], Ui::entityCriteria('i')]]) as $r) {
    foreach (explode(',', (string) $r['cve_list']) as $pk) {
        $affected[(int) $pk] = true;
    }
}
$others = [];
foreach ($DB->request(['SELECT' => ['c.id', 'c.cve_id', 'c.cvss_score', 'c.severity', 'c.is_kev', 'c.nvd_status'], 'DISTINCT' => true, 'FROM' => 'glpi_plugin_vulnwatch_cves AS c',
    'INNER JOIN' => ['glpi_plugin_vulnwatch_cves_bulletins AS cb' => ['ON' => ['cb' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
        'glpi_plugin_vulnwatch_bulletins AS b' => ['ON' => ['cb' => 'plugin_vulnwatch_bulletins_id', 'b' => 'id']],
        'glpi_plugin_vulnwatch_feeds AS fe' => ['ON' => ['b' => 'plugin_vulnwatch_feeds_id', 'fe' => 'id']]],
    'WHERE' => [$feedScope], 'ORDER' => ['c.cvss_score DESC'], 'LIMIT' => 500]) as $c) {
    if (!isset($affected[(int) $c['id']])) {
        $others[] = $c;
    }
}
echo "<details class='mt-4'><summary>" . Ui::e(sprintf(__('%d CVE citées par vos flux sans actif concerné dans votre périmètre', 'vulnwatch'), count($others))) . "</summary><table class='table table-sm'><tbody>";
foreach ($others as $c) {
    echo '<tr><td>' . Ui::cveLink($c['cve_id'], (int) $c['id']) . '</td><td>' . Ui::e($c['cvss_score'] ?? '—') . ' ' . Ui::e(Cve::severityLabel($c['severity'])) . '</td><td>' . ($c['is_kev'] ? Ui::badge(__('KEV', 'vulnwatch'), 'bg-dark') : '') . '</td><td class="small text-muted">NVD : ' . Ui::e($c['nvd_status']) . '</td></tr>';
}
echo '</tbody></table></details></div>';
Html::footer();
