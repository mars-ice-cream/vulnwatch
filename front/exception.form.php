<?php

use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\RiskAcceptance;

Session::checkRight(Menu::$rightname, UPDATE);

if (isset($_POST['accept_risk'])) {
    $ids = array_map('intval', (array) ($_POST['finding_items'] ?? []));
    if ($ids === []) {
        Session::addMessageAfterRedirect(__('Sélectionnez au moins un actif.', 'vulnwatch'), false, WARNING);
    } else {
        $r = RiskAcceptance::accept($ids, (string) ($_POST['reason'] ?? ''), (string) ($_POST['date_end'] ?? ''), (int) ($_POST['users_id_validator'] ?? 0));
        if ($r['error'] !== null) {
            Session::addMessageAfterRedirect(htmlescape($r['error']), false, ERROR);
        } else {
            Session::addMessageAfterRedirect(htmlescape(sprintf(__('Risque accepté pour %1$d rattachement(s) ; %2$d ignoré(s) (hors périmètre ou déjà corrigé).', 'vulnwatch'), $r['accepted'], $r['skipped'])));
        }
    }
} elseif (isset($_POST['revoke'])) {
    $reason = trim((string) ($_POST['revoke_reason'] ?? ''));
    if (RiskAcceptance::revoke((int) ($_POST['id'] ?? 0), $reason !== '' ? $reason : 'Révoquée')) {
        Session::addMessageAfterRedirect(__('Acceptation révoquée : l\'alerte redevient à traiter.', 'vulnwatch'));
    } else {
        Session::addMessageAfterRedirect(__('Acceptation introuvable ou déjà terminée.', 'vulnwatch'), false, ERROR);
    }
}
Html::back();
