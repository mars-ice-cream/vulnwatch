<?php

use GlpiPlugin\Vulnwatch\Cve;
use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Report;

Session::checkRight(Menu::$rightname, READ);

$entity = (int) ($_GET['entities_id'] ?? -1);
if (!in_array($entity, array_map('intval', $_SESSION['glpiactiveentities'] ?? []), true)) {
    throw new \Glpi\Exception\Http\AccessDeniedHttpException();
}
$entities = !empty($_GET['recursive']) ? array_values(array_intersect(
    array_map('intval', getSonsOf('glpi_entities', $entity)),
    array_map('intval', $_SESSION['glpiactiveentities'])
)) : [$entity];
$scope = ($_GET['scope'] ?? 'open') === 'all' ? 'all' : 'open';
$where = ['i.entities_id' => $entities, 'f.status' => ['established', 'to_check']];
if ($scope === 'open') {
    $where['i.state'] = ['active', 'unverified'];
}
$rows = Report::items($where, 50000);

$name = trim(preg_replace('/[^A-Za-z0-9_-]+/', '_', (string) iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', Dropdown::getDropdownName('glpi_entities', $entity))), '_');
header('Content-Type: text/csv; charset=UTF-8');
header('Content-Disposition: attachment; filename="vulnwatch_' . $name . '_' . date('Y-m-d') . '.csv"');
header('Cache-Control: no-store');
$out = fopen('php://output', 'w');
fwrite($out, "\xEF\xBB\xBF");
$cell = static function (mixed $v): string {
    $v = (string) $v;
    // Pas d'interprétation de formule à l'ouverture dans un tableur
    return preg_match('/^[=+\-@\t\r]/', $v) ? "'" . $v : $v;
};
fputcsv($out, [__('Entité', 'vulnwatch'), 'CVE', __('Priorité', 'vulnwatch'), 'Score', 'CVSS', __('Gravité', 'vulnwatch'), 'EPSS (%)', __('Exploitée (KEV)', 'vulnwatch'), __('Actif', 'vulnwatch'), __('Type', 'vulnwatch'), __('Logiciel', 'vulnwatch'), __('Version', 'vulnwatch'), __('Version corrigée', 'vulnwatch'), __('Statut détection', 'vulnwatch'), __('Confiance (%)', 'vulnwatch'), 'Source', __('Suivi', 'vulnwatch'), __('Première détection', 'vulnwatch'), __('Correction observée', 'vulnwatch'), __('Risque accepté jusqu\'au', 'vulnwatch'), __('Motif acceptation', 'vulnwatch'), 'Ticket'], ';', '"', '');
$status = ['established' => __('Établie', 'vulnwatch'), 'to_check' => __('À vérifier', 'vulnwatch')];
$state = ['active' => __('Ouverte', 'vulnwatch'), 'fixed' => __('Corrigée', 'vulnwatch'), 'unverified' => __('Disparition non confirmée', 'vulnwatch'), 'out_of_scope' => __('Hors périmètre', 'vulnwatch'), 'closed' => __('Close', 'vulnwatch')];
$source = ['nvd' => 'NVD', 'cve5' => 'CVE.org', 'distro' => __('Avis distribution', 'vulnwatch'), 'msrc' => __('Bulletin Microsoft', 'vulnwatch'), 'kev_name' => __('CISA KEV (nom du produit)', 'vulnwatch')];
foreach ($rows as $r) {
    $asset = '';
    if (($item = getItemForItemtype($r['itemtype'])) && $item->getFromDB((int) $r['items_id'])) {
        $asset = (string) $item->fields['name'];
    }
    fputcsv($out, array_map($cell, [
        Dropdown::getDropdownName('glpi_entities', (int) $r['entities_id']), $r['cve_id'], $r['priority']['level'], $r['priority']['score'],
        $r['cvss_score'], Cve::severityLabel($r['severity']), $r['epss_score'] !== null ? number_format((float) $r['epss_score'] * 100, 2, ',', '') : '',
        $r['is_kev'] ? 'oui' : 'non', $asset, $r['itemtype']::getTypeName(1), $r['software'], $r['version_found'], $r['fixed_version'],
        $status[$r['fstatus']] ?? $r['fstatus'], $r['confidence'], $source[$r['source'] ?? 'nvd'] ?? '', $state[$r['state']] ?? $r['state'],
        $r['date_first_seen'], $r['date_fixed'], $r['exc_id'] ? $r['exc_end'] : '', $r['exc_id'] ? $r['exc_reason'] : '', $r['tickets_id'] ?: '',
    ]), ';', '"', '');
}
fclose($out);
