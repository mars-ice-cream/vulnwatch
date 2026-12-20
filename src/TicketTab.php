<?php

namespace GlpiPlugin\Vulnwatch;

use CommonGLPI;
use Html;
use Session;
use Ticket;

/**
 * Onglet « VulnWatch » d'un ticket de campagne : état de la vérification, actifs restants
 * et déclaration de correction quand l'inventaire ne peut pas la montrer.
 */
final class TicketTab extends Compat\PluginRightItem
{
    public static function getTypeName($nb = 0)
    {
        return 'VulnWatch';
    }

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)
    {
        if (!$item instanceof Ticket || $item->isNewItem() || !Session::haveRight(self::$rightname, READ)
            || Verification::campaignsOfTicket((int) $item->getID()) === []) {
            return '';
        }
        $n = ($_SESSION['glpishow_count_on_tabs'] ?? false) ? count(Verification::openItems(Verification::campaignsOfTicket((int) $item->getID()))) : 0;
        return self::createTabEntry(self::getTypeName(), $n, null, 'ti ti-shield-check');
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0)
    {
        if (!$item instanceof Ticket || !$item->can($item->getID(), READ)) {
            return false;
        }
        self::show($item);
        return true;
    }

    public static function show(Ticket $ticket): void
    {
        $ticketId = (int) $ticket->getID();
        $campaigns = Verification::campaignsOfTicket($ticketId);
        // Déclarer engage le traitement du ticket : droit Modifier de VulnWatch ET droit de modifier ce ticket
        $canAct = Session::haveRight(self::$rightname, UPDATE) && $ticket->can($ticketId, UPDATE);
        $me = (int) Session::getLoginUserID();
        $needValidation = Config::getBool('attest_require_validation');
        $v = Verification::lastForTicket($ticketId);

        echo "<div class='p-3'>";
        echo '<h3>' . __('Vérification de la campagne', 'vulnwatch') . '</h3>';
        if (!Config::getBool('verify_enabled')) {
            echo "<p class='text-muted'>" . __('Vérification automatique désactivée dans la configuration de VulnWatch.', 'vulnwatch') . '</p>';
        } elseif ($v === null) {
            echo '<p>' . __('Passez le ticket en « Résolu » : VulnWatch demandera un inventaire aux postes concernés, puis clôturera le ticket si tout est corrigé ou le remettra en cours avec ce qui reste.', 'vulnwatch') . '</p>';
        } else {
            [$label, $class] = [
                'pending'   => ['En cours : inventaires demandés, résultat au plus tard le ' . Html::convDateTime($v['date_deadline']), 'bg-warning text-dark'],
                'closed'    => ['Réussie le ' . Html::convDateTime($v['date_end']) . ' : ticket clos', 'bg-success'],
                'reopened'  => ['Incomplète le ' . Html::convDateTime($v['date_end']) . ' : ticket remis en cours', 'bg-danger'],
                'cancelled' => ['Annulée (ticket modifié avant la fin)', 'bg-secondary'],
            ][$v['status']] ?? [$v['status'], 'bg-secondary'];
            echo '<p>' . Ui::badge($label, $class) . '</p>';
            $requests = json_decode((string) $v['requests'], true) ?: [];
            if ($requests !== []) {
                echo "<details class='mb-3'><summary class='small'>" . __('Demandes d\'inventaire', 'vulnwatch') . "</summary><ul class='small'>";
                foreach ($requests as $r) {
                    echo '<li>' . Ui::e($r['name']) . ' : ' . Ui::e($r['answer'] === 'pending' ? 'en attente de l\'action automatique' : $r['detail']) . '</li>';
                }
                echo '</ul></details>';
            }
        }

        $rows = Verification::openItems($campaigns);
        echo '<h4>' . __('Reste à traiter', 'vulnwatch') . ' (' . count($rows) . ')</h4>';
        if ($rows === []) {
            echo "<p class='text-muted'>" . __('Plus rien d\'ouvert dans cette campagne (corrigé ou risque accepté).', 'vulnwatch') . '</p></div>';
            return;
        }
        if ($canAct) {
            echo "<form method='post' action='" . Ui::e(Menu::url('verification.form.php')) . "'>";
            echo Html::hidden('tickets_id', ['value' => $ticketId]);
        }
        echo "<div class='table-responsive'><table class='table table-sm align-middle'><thead><tr>" . ($canAct ? '<th></th>' : '')
            . '<th>' . __('Actif', 'vulnwatch') . '</th><th>' . __('Dernier inventaire', 'vulnwatch') . '</th><th>CVE</th><th>'
            . __('Version relevée', 'vulnwatch') . '</th><th>' . __('Attendue', 'vulnwatch') . '</th><th>' . __('Déclaration', 'vulnwatch') . '</th></tr></thead><tbody>';
        foreach ($rows as $r) {
            $last = Inventory::assetState($r['itemtype'], (int) $r['items_id'])['last_inventory_update'];
            echo '<tr>' . ($canAct ? "<td><input type='checkbox' class='form-check-input' name='finding_items[]' value='" . (int) $r['id'] . "'></td>" : '');
            echo '<td>' . Ui::itemLink($r['itemtype'], (int) $r['items_id']) . '</td><td>' . Ui::staleBadge($last) . '</td>';
            echo '<td>' . Ui::cveLink($r['cve_id'], (int) $r['plugin_vulnwatch_cves_id']) . '</td>';
            echo '<td>' . Ui::e($r['software'] ?? $r['product_label']) . ' <code>' . Ui::e($r['version_found']) . '</code>'
                . ($r['state'] === 'unverified' ? '<div class="small text-muted">' . Ui::e($r['fix_detail']) . '</div>' : '') . '</td>';
            echo '<td>' . Ui::e($r['fixed_version'] ?: '—') . '</td><td>';
            if ($r['attest_kind'] !== '') {
                echo Verification::badge($r) . '<div class="small">' . Ui::e($r['attest_reason']) . ' — ' . Ui::e(getUserName((int) $r['attest_users_id'])) . '</div>';
                if ($canAct && !Verification::isEffective($r) && (int) $r['attest_users_id'] !== $me) {
                    echo "<button type='submit' formnovalidate class='btn btn-sm btn-outline-success me-2' name='validate' value='" . (int) $r['id'] . "'>" . __('Valider', 'vulnwatch') . '</button>';
                } elseif ($canAct && !Verification::isEffective($r)) {
                    echo "<div class='small text-muted'>" . __('À faire valider par une autre personne', 'vulnwatch') . '</div>';
                }
                if ($canAct) {
                    echo "<button type='submit' formnovalidate class='btn btn-link btn-sm p-0' name='withdraw' value='" . (int) $r['id'] . "'>" . __('Retirer', 'vulnwatch') . '</button>';
                }
            }
            echo '</td></tr>';
        }
        echo '</tbody></table></div>';
        if ($canAct) {
            echo "<div class='card card-body bg-light'><strong>" . __('Le poste est corrigé mais l\'inventaire ne le montre pas ?', 'vulnwatch') . '</strong>'
                . "<p class='small mb-2'>" . __('Déclarez la correction pour les lignes cochées. Elle est tracée à votre nom, reste visible comme « Correction déclarée », compte comme corrigée à la prochaine vérification, et tombe d\'elle-même dès qu\'un inventaire apporte une information nouvelle (nouvel inventaire pour « inventaire impossible », autre version remontée pour « version mal remontée »), et au plus tard au bout de ', 'vulnwatch')
                . (int) Config::getInt('attest_max_days') . __(' jours.', 'vulnwatch')
                . ($needValidation ? ' ' . __('Elle ne compte qu\'après validation par une autre personne ayant le droit Modifier de VulnWatch.', 'vulnwatch') : '') . '</p>';
            echo "<div class='d-flex flex-wrap gap-2 align-items-start'><select name='kind' class='form-select form-select-sm w-auto'>";
            foreach (Verification::ATTEST_KINDS as $k => $l) {
                echo "<option value='" . Ui::e($k) . "'>" . Ui::e($l) . '</option>';
            }
            echo "</select><input type='text' class='form-control form-control-sm' style='max-width:40rem' name='reason' required minlength='10' placeholder='"
                . Ui::e(__('Ce qui a été fait et constaté (ex. : Firefox 133.0.3 vérifié dans « À propos », l\'agent remonte encore 128.0)', 'vulnwatch')) . "'>";
            echo Html::submit(__('Déclarer corrigé', 'vulnwatch'), ['name' => 'attest', 'class' => 'btn btn-sm btn-primary']) . '</div></div>';
            Html::closeForm();
        }
        echo '</div>';
    }
}
