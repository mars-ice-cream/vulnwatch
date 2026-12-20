<?php

use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Verification;

Session::checkRight(Menu::$rightname, UPDATE);

$ticket = new Ticket();
$ticketId = (int) ($_POST['tickets_id'] ?? 0);
if (!$ticket->getFromDB($ticketId) || !$ticket->can($ticketId, UPDATE)) {
    Html::displayRightError();
}
// Seules les lignes encore ouvertes de CE ticket de campagne sont acceptées
$allowed = array_map('intval', array_column(Verification::openItems(Verification::campaignsOfTicket($ticketId)), 'id'));

if (isset($_POST['validate'])) {
    $id = (int) $_POST['validate'];
    $r = in_array($id, $allowed, true) ? Verification::validate([$id]) : ['done' => 0];
    if ($r['done'] === 1) {
        Session::addMessageAfterRedirect(__('Déclaration validée.', 'vulnwatch'));
    } else {
        Session::addMessageAfterRedirect(__('Validation impossible : on ne valide pas sa propre déclaration.', 'vulnwatch'), false, ERROR);
    }
} elseif (isset($_POST['withdraw'])) {
    $id = (int) $_POST['withdraw'];
    if (in_array($id, $allowed, true) && Verification::withdraw($id)) {
        Session::addMessageAfterRedirect(__('Déclaration retirée : la ligne redevient à traiter.', 'vulnwatch'));
    } else {
        Session::addMessageAfterRedirect(__('Déclaration introuvable.', 'vulnwatch'), false, ERROR);
    }
} elseif (isset($_POST['attest'])) {
    $ids = array_values(array_intersect(array_map('intval', (array) ($_POST['finding_items'] ?? [])), $allowed));
    if ($ids === []) {
        Session::addMessageAfterRedirect(__('Cochez au moins une ligne.', 'vulnwatch'), false, WARNING);
    } else {
        $r = Verification::attest($ids, (string) ($_POST['kind'] ?? ''), (string) ($_POST['reason'] ?? ''));
        if ($r['error'] !== null) {
            Session::addMessageAfterRedirect(htmlescape($r['error']), false, ERROR);
        } else {
            Session::addMessageAfterRedirect(htmlescape(sprintf(__('%1$d correction(s) déclarée(s), %2$d ignorée(s). Repassez le ticket en « Résolu » pour relancer la vérification.', 'vulnwatch'), $r['done'], $r['skipped'])));
        }
    }
}
Html::back();
