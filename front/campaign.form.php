<?php

use GlpiPlugin\Vulnwatch\Campaign;
use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Verification;

$ids = array_map('intval', (array) ($_POST['finding_items'] ?? []));

if (isset($_POST['request_inventory'])) {
    // Inventaire immédiat des actifs cochés (même appel que « Forcer l'inventaire », mêmes garde-fous que la vérification)
    Session::checkRight(Menu::$rightname, UPDATE);
    /** @var DBmysql $DB */
    global $DB;
    $assets = [];
    foreach ($DB->request(['SELECT' => ['itemtype', 'items_id', 'entities_id'], 'FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['id' => $ids ?: [0]]]) as $r) {
        if (Session::haveAccessToEntity((int) $r['entities_id'])) {
            $assets[$r['itemtype'] . '|' . $r['items_id']] = [$r['itemtype'], (int) $r['items_id']];
        }
    }
    if ($assets === []) {
        Session::addMessageAfterRedirect(__('Sélectionnez au moins un actif.', 'vulnwatch'), false, WARNING);
    } else {
        $ok = 0;
        $ko = [];
        foreach (array_slice($assets, 0, 50) as [$itemtype, $id]) {
            [$answer, $detail] = Verification::requestInventoryFor($itemtype, $id);
            if ($answer === 'requested') {
                $ok++;
            } else {
                $ko[] = \GlpiPlugin\Vulnwatch\Inventory::assetState($itemtype, $id)['name'] . ' : ' . $detail;
            }
        }
        Session::addMessageAfterRedirect(htmlescape(sprintf(__('Inventaire demandé à %1$d actif(s). Les résultats seront à jour à la prochaine analyse.', 'vulnwatch'), $ok)));
        foreach (array_slice($ko, 0, 10) as $line) {
            Session::addMessageAfterRedirect(htmlescape($line), false, WARNING);
        }
    }
    Html::back();
}

Session::checkRight(Menu::$rightname, CREATE);
Session::checkRight('ticket', CREATE);

if (isset($_POST['add_to_campaign'])) {
    if ($ids === []) {
        Session::addMessageAfterRedirect(__('Sélectionnez au moins une alerte.', 'vulnwatch'), false, WARNING);
    } else {
        $r = Campaign::addFindingItems($ids, !empty($_POST['include_stale']));
        $links = implode(', ', array_map(static fn($t) => '<a href="' . htmlescape(Ticket::getFormURLWithID($t)) . '">#' . (int) $t . '</a>', $r['tickets']));
        Session::addMessageAfterRedirect(sprintf(
            __('%1$d ticket(s) créé(s), %2$d complété(s), %3$d alerte(s) rattachée(s), %4$d déjà rattachée(s) ou hors périmètre. Tickets : %5$s', 'vulnwatch'),
            $r['tickets_created'], $r['tickets_updated'], $r['items_added'], $r['skipped'], $links ?: '—'
        ), false, $r['errors'] === [] ? INFO : ERROR);
        if ($r['stale'] !== []) {
            Session::addMessageAfterRedirect(htmlescape(sprintf(
                __('%1$d actif(s) laissé(s) de côté, inventaire trop ancien : %2$s. Demandez d\'abord un inventaire, ou cochez « inclure les inventaires anciens ».', 'vulnwatch'),
                count($r['stale']), implode(', ', array_slice($r['stale'], 0, 15)) . (count($r['stale']) > 15 ? '…' : '')
            )), false, WARNING);
        }
        foreach ($r['errors'] as $e) {
            Session::addMessageAfterRedirect(htmlescape($e), false, ERROR);
        }
    }
}
Html::back();
