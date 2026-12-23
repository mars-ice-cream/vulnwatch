<?php

use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\RiskAcceptance;
use GlpiPlugin\Vulnwatch\Ui;

Session::checkRight(Menu::$rightname, READ);
Ui::header(__('Risques acceptés', 'vulnwatch'), 'exception');

$filter = in_array($_GET['filter'] ?? 'active', ['active', 'ended', 'all'], true) ? ($_GET['filter'] ?? 'active') : 'active';
$canEdit = Session::haveRight(Menu::$rightname, UPDATE);
echo "<div class='container-fluid'>";
echo "<p class='text-muted'>" . __('Une acceptation porte sur un actif et une CVE, avec un motif, une échéance et un validateur. Pour en créer une : cochez les actifs dans la vue par CVE puis « Accepter le risque… ».', 'vulnwatch') . '</p>';
echo "<div class='btn-group mb-3'>";
foreach (['active' => __('En cours', 'vulnwatch'), 'ended' => __('Échues ou révoquées', 'vulnwatch'), 'all' => __('Toutes', 'vulnwatch')] as $k => $l) {
    echo "<a class='btn btn-sm " . ($k === $filter ? 'btn-primary' : 'btn-outline-primary') . "' href='" . Ui::e(Menu::url('exception.php', ['filter' => $k])) . "'>" . Ui::e($l) . '</a>';
}
echo '</div>';

$rows = RiskAcceptance::listVisible($filter);
echo "<table class='table table-sm table-hover align-middle'><thead><tr><th>CVE</th><th>" . __('Actif', 'vulnwatch') . "</th><th>" . __('Entité', 'vulnwatch') . "</th><th>" . __('Logiciel', 'vulnwatch') . "</th><th>" . __('Motif', 'vulnwatch') . "</th><th>" . __('Échéance', 'vulnwatch') . "</th><th>" . __('Validé par', 'vulnwatch') . "</th><th>" . __('Saisi par', 'vulnwatch') . "</th><th>" . __('État', 'vulnwatch') . "</th><th></th></tr></thead><tbody>";
$today = date('Y-m-d');
foreach ($rows as $e) {
    $state = $e['is_revoked'] ? Ui::badge(__('Révoquée', 'vulnwatch'), 'bg-secondary') : ($e['date_end'] < $today ? Ui::badge(__('Échue', 'vulnwatch'), 'bg-warning text-dark')
        : (strtotime($e['date_end']) - time() < 15 * DAY_TIMESTAMP ? Ui::badge(__('Échéance proche', 'vulnwatch'), 'bg-orange') : Ui::badge(__('En cours', 'vulnwatch'), 'bg-success')));
    if ($e['istate'] !== null && $e['istate'] !== 'active') {
        $state .= ' ' . Ui::itemStateBadge((string) $e['istate']);
    }
    echo '<tr><td>' . Ui::cveLink((string) $e['cve_id'], (int) $e['plugin_vulnwatch_cves_id']) . '</td>'
        . '<td>' . Ui::itemLink($e['itemtype'], (int) $e['items_id']) . '</td>'
        . "<td class='small'>" . Ui::e(Dropdown::getDropdownName('glpi_entities', (int) $e['entities_id'])) . '</td>'
        . '<td>' . Ui::e($e['software']) . ' <code>' . Ui::e($e['version_found']) . '</code></td>'
        . "<td class='small' style='max-width:320px'>" . nl2br(Ui::e($e['reason']))
        . ($e['is_revoked'] ? "<br><em class='text-muted'>Révoquée par " . Ui::e(getUserName((int) $e['users_id_revoke'])) . ' le ' . Ui::e(Html::convDateTime($e['date_revoke'])) . ' : ' . Ui::e($e['revoke_reason']) . '</em>' : '') . '</td>'
        . '<td>' . Ui::e(Html::convDate($e['date_end'])) . '</td>'
        . '<td>' . Ui::e(getUserName((int) $e['users_id_validator'])) . '</td>'
        . "<td class='small'>" . Ui::e(getUserName((int) $e['users_id'])) . '<br>' . Ui::e(Html::convDateTime($e['date_creation'])) . '</td>'
        . '<td>' . $state . '</td><td>';
    if ($canEdit && !$e['is_revoked'] && $e['date_end'] >= $today) {
        echo "<form method='post' action='" . Ui::e(Menu::url('exception.form.php')) . "' class='d-flex gap-1'>"
            . Html::hidden('id', ['value' => (int) $e['id']])
            . "<input type='text' name='revoke_reason' class='form-control form-control-sm' placeholder='" . __('Motif de révocation', 'vulnwatch') . "'>"
            . Html::submit(__('Révoquer', 'vulnwatch'), ['name' => 'revoke', 'class' => 'btn btn-sm btn-outline-danger']);
        Html::closeForm();
    }
    echo '</td></tr>';
}
if ($rows === []) {
    echo "<tr><td colspan='10' class='text-muted'>" . __('Aucune acceptation dans votre périmètre.', 'vulnwatch') . '</td></tr>';
}
echo '</tbody></table></div>';
Html::footer();
