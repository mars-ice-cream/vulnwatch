<?php

use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Stats;
use GlpiPlugin\Vulnwatch\Ui;

Session::checkRight(Menu::$rightname, READ);
Ui::header(__('Indicateurs', 'vulnwatch'), 'stats');

$days = max(1, min(365, (int) ($_GET['days'] ?? 15)));
$rows = Stats::rows();
$delays = Stats::fixDelays($rows);
$byEntity = Stats::byEntity($rows, $days);
$monthly = Stats::monthly($rows);
$fmt = static fn(?float $v) => $v === null ? '—' : sprintf(__('%s j', 'vulnwatch'), number_format($v, 1, ',', ' '));

echo "<div class='container-fluid'>";
echo "<p class='text-muted small'>" . __('Calculés sur les rattachements établis ou à vérifier de votre périmètre, avec la priorité actuelle de chaque alerte. Les corrections sont celles observées dans l\'inventaire.', 'vulnwatch') . '</p>';

// Délai de correction par priorité
echo '<h3>' . __('Délai de correction par priorité (12 derniers mois)', 'vulnwatch') . '</h3><div class="row">';
foreach ($delays as $lvl => $d) {
    echo Ui::card($lvl . ' — délai moyen', $fmt($d['avg']), Ui::e(sprintf(__('médiane %s · %d correction(s)', 'vulnwatch'), $fmt($d['median']), $d['count'])));
}
echo '</div>';

// Par client
echo "<div class='d-flex align-items-center gap-3 mt-3'><h3 class='mb-0'>" . __('Par entité', 'vulnwatch') . '</h3>';
echo "<form method='get' class='d-flex align-items-center gap-1 small'>" . __('P1 ouvertes depuis plus de', 'vulnwatch')
    . " <input type='number' name='days' min='1' max='365' value='" . $days . "' class='form-control form-control-sm' style='width:5em'> " . __('jours', 'vulnwatch')
    . " <button class='btn btn-sm btn-outline-primary'>OK</button></form></div>";
echo "<table class='table table-sm table-hover mt-2'><thead><tr><th>" . __('Entité', 'vulnwatch') . "</th><th>" . __('Alertes ouvertes', 'vulnwatch') . "</th><th>" . __('dont P1', 'vulnwatch') . "</th><th>P1 ouvertes &gt; " . $days . " j</th><th>" . __('P1 la plus ancienne', 'vulnwatch') . "</th><th>" . __('Risques acceptés', 'vulnwatch') . "</th><th>" . __('Corrigées (12 mois)', 'vulnwatch') . "</th><th>" . __('Export', 'vulnwatch') . "</th></tr></thead><tbody>";
foreach ($byEntity as $e => $c) {
    echo '<tr><td>' . Ui::e(Dropdown::getDropdownName('glpi_entities', $e)) . '</td><td>' . $c['open'] . '</td><td>' . $c['p1'] . '</td>'
        . '<td>' . ($c['p1_old'] > 0 ? Ui::badge((string) $c['p1_old'], 'bg-danger') : '0') . '</td>'
        . '<td>' . ($c['oldest_p1'] !== null ? sprintf(__('%s j', 'vulnwatch'), $c['oldest_p1']) : '—') . '</td><td>' . $c['accepted'] . '</td><td>' . $c['fixed_12m'] . '</td>'
        . "<td><a class='btn btn-sm btn-outline-secondary' href='" . Ui::e(Menu::url('export.php', ['entities_id' => $e])) . "'><i class='ti ti-file-spreadsheet me-1'></i>CSV</a></td></tr>";
}
if ($byEntity === []) {
    echo "<tr><td colspan='8' class='text-muted'>" . __('Aucune donnée dans votre périmètre.', 'vulnwatch') . '</td></tr>';
}
echo '</tbody></table>';

// Évolution mensuelle
echo '<h3>' . __('Évolution mois par mois', 'vulnwatch') . '</h3>';
$max = max(1, ...array_map(static fn($m) => max($m['open'], $m['new'], $m['fixed']), $monthly));
echo "<table class='table table-sm align-middle'><thead><tr><th>" . __('Mois', 'vulnwatch') . "</th><th>" . __('Nouvelles', 'vulnwatch') . "</th><th>" . __('Corrigées', 'vulnwatch') . "</th><th>" . __('Ouvertes fin de mois', 'vulnwatch') . "</th><th>" . __('dont P1', 'vulnwatch') . "</th><th style='width:40%'></th></tr></thead><tbody>";
foreach ($monthly as $m) {
    $w = static fn(int $v) => round(100 * $v / $max, 1);
    echo '<tr><td>' . Ui::e($m['month']) . '</td><td>' . $m['new'] . '</td><td>' . $m['fixed'] . '</td><td>' . $m['open'] . '</td><td>' . $m['open_p1'] . '</td>'
        . "<td><div class='d-flex flex-column gap-1' title='" . Ui::e(__('Ouvertes / nouvelles / corrigées', 'vulnwatch')) . "'>"
        . "<div class='bg-danger' style='height:6px;width:" . $w($m['open']) . "%'></div>"
        . "<div class='bg-warning' style='height:4px;width:" . $w($m['new']) . "%'></div>"
        . "<div class='bg-success' style='height:4px;width:" . $w($m['fixed']) . "%'></div></div></td></tr>";
}
echo '</tbody></table>';
echo "<p class='small text-muted'><span class='badge bg-danger'>&nbsp;</span> " . __('ouvertes', 'vulnwatch') . " <span class='badge bg-warning'>&nbsp;</span> " . __('nouvelles', 'vulnwatch') . " <span class='badge bg-success'>&nbsp;</span> " . __('corrigées.', 'vulnwatch') . ' '
    . __('Le stock de fin de mois est reconstitué à partir des dates de détection et de correction : il n\'existe que depuis l\'installation du plugin.', 'vulnwatch') . '</p>';

// Export
echo '<h3>' . __('Export par entité', 'vulnwatch') . '</h3>';
echo "<form method='get' action='" . Ui::e(Menu::url('export.php')) . "' class='d-flex flex-wrap gap-2 align-items-end'>";
echo "<div><label class='form-label'>" . __('Entité', 'vulnwatch') . "</label><select name='entities_id' class='form-select'>";
foreach (Stats::visibleEntities() as $id => $name) {
    echo "<option value='" . $id . "'>" . Ui::e($name) . '</option>';
}
echo "</select></div><div><label class='form-label'>" . __('Contenu', 'vulnwatch') . "</label><select name='scope' class='form-select'><option value='open'>" . __('Alertes ouvertes (dont risques acceptés)', 'vulnwatch') . "</option><option value='all'>" . __("Tout l'historique (ouvertes et corrigées)", 'vulnwatch') . "</option></select></div>";
echo "<div class='form-check mb-2'><input class='form-check-input' type='checkbox' name='recursive' value='1' id='vwrec'><label class='form-check-label' for='vwrec'>" . __('Inclure les sous-entités', 'vulnwatch') . "</label></div>";
echo "<button class='btn btn-primary'><i class='ti ti-download me-1'></i>" . __('Télécharger le CSV', 'vulnwatch') . "</button></form>";
echo "<p class='small text-muted mt-1'>" . __('Fichier CSV (séparateur point-virgule, UTF-8) qui s\'ouvre directement dans Excel ou LibreOffice.', 'vulnwatch') . '</p>';
echo '</div>';
Html::footer();
