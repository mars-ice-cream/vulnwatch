<?php

use GlpiPlugin\Vulnwatch\Logger;
use GlpiPlugin\Vulnwatch\MappingExchange;
use GlpiPlugin\Vulnwatch\Matching\Dictionary;
use GlpiPlugin\Vulnwatch\Matching\Normalizer;
use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Ui;

/** @var DBmysql $DB */
global $DB;
// Les associations valent pour toutes les entités : elles relèvent de l'administration du plugin
Session::checkRight('plugin_vulnwatch_config', READ);
$T = 'glpi_plugin_vulnwatch_mappings';

// Export des décisions (validées, rejetées, saisies) pour une autre instance GLPI
if (isset($_GET['export'])) {
    $statuses = !empty($_GET['with_auto']) ? ['validated', 'rejected', 'auto'] : ['validated', 'rejected'];
    $data = MappingExchange::export($statuses);
    if (in_array('auto', $statuses, true)) {
        // Les associations automatiques sont exportées comme validées : c'est leur usage sur l'autre instance
        foreach ($data['mappings'] as &$m) {
            $m['status'] = $m['status'] === 'auto' ? 'validated' : $m['status'];
        }
        unset($m);
    }
    header('Content-Type: application/json; charset=UTF-8');
    header('Content-Disposition: attachment; filename="vulnwatch-associations-' . date('Y-m-d') . '.json"');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    return;
}

if (isset($_POST['import_mappings'])) {
    Session::checkRight('plugin_vulnwatch_config', UPDATE);
    $f = $_FILES['mappings_file'] ?? null;
    if (!is_array($f) || ($f['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK || !is_uploaded_file((string) $f['tmp_name'])) {
        Session::addMessageAfterRedirect(__('Choisissez un fichier d\'export VulnWatch (.json).', 'vulnwatch'), false, ERROR);
    } elseif ((int) $f['size'] > MappingExchange::MAX_BYTES) {
        Session::addMessageAfterRedirect(__('Fichier trop volumineux (2 Mo au plus).', 'vulnwatch'), false, ERROR);
    } else {
        $r = MappingExchange::import((string) file_get_contents((string) $f['tmp_name']), !empty($_POST['overwrite']), mb_substr(basename((string) $f['name']), 0, 100));
        if ($r['error'] !== null) {
            Session::addMessageAfterRedirect(htmlescape($r['error']), false, ERROR);
        } else {
            Session::addMessageAfterRedirect(htmlescape(sprintf(__('Import : %1$d ajoutée(s), %2$d mise(s) à jour, %3$d décision(s) locale(s) conservée(s), %4$d identique(s), %5$d ligne(s) invalide(s). Appliqué à la prochaine analyse.', 'vulnwatch'),
                $r['added'], $r['updated'], $r['kept_local'], $r['unchanged'], $r['invalid'])));
        }
    }
    Html::back();
}

if (isset($_POST['mapping_action'])) {
    Session::checkRight('plugin_vulnwatch_config', UPDATE);
    $now = $_SESSION['glpi_currenttime'];
    $action = (string) $_POST['mapping_action'];
    if ($action === 'add') {
        $name = Normalizer::softwareName((string) ($_POST['software_name'] ?? ''));
        $manuf = Normalizer::manufacturer((string) ($_POST['manufacturer'] ?? ''));
        $vendor = strtolower(trim((string) ($_POST['vendor'] ?? '')));
        $product = strtolower(trim((string) ($_POST['product'] ?? '')));
        if ($name === '' || !preg_match('/^[a-z0-9_\-.\\\\+&!~]+$/', $vendor) || !preg_match('/^[a-z0-9_\-.\\\\+&!~]+$/', $product)) {
            Session::addMessageAfterRedirect(__('Nom, vendor et product CPE obligatoires (format CPE).', 'vulnwatch'), false, ERROR);
        } else {
            $DB->updateOrInsert($T, ['status' => 'validated', 'confidence' => 100, 'reason' => __('Association saisie manuellement', 'vulnwatch'), 'users_id' => Session::getLoginUserID(),
                'date_decision' => $now, 'date_mod' => $now, 'sample_name' => (string) $_POST['software_name'], 'sample_manufacturer' => (string) ($_POST['manufacturer'] ?? ''), 'date_creation' => $now],
                ['name_norm' => $name, 'manufacturer_norm' => $manuf, 'vendor' => $vendor, 'product' => $product]);
            Logger::decision('mapping_add', 'mapping', 0, compact('name', 'manuf', 'vendor', 'product'));
        }
    } else {
        // Une ligne (« validate:12 ») ou en masse (cases cochées + bouton de la barre)
        $ids = [];
        if (preg_match('/^(validate|reject|reset):(\d+)$/', $action, $mm)) {
            $action = $mm[1];
            $ids = [(int) $mm[2]];
            $comment = (string) ($_POST['comment'][$mm[2]] ?? '');
        } else {
            $ids = array_values(array_unique(array_map('intval', (array) ($_POST['ids'] ?? []))));
            $comment = (string) ($_POST['bulk_comment'] ?? '');
        }
        $map = ['validate' => ['validated', 100], 'reject' => ['rejected', 0], 'reset' => ['proposed', 50]];
        $n = 0;
        if (isset($map[$action]) && $ids !== []) {
            [$st, $conf] = $map[$action];
            foreach ($DB->request(['FROM' => $T, 'WHERE' => ['id' => array_slice($ids, 0, 1000)]]) as $row) {
                if ($row['status'] === $st) {
                    continue;
                }
                $DB->update($T, ['status' => $st, 'confidence' => $conf, 'users_id' => Session::getLoginUserID(), 'date_decision' => $now, 'date_mod' => $now,
                    'comment' => mb_substr($comment, 0, 1000)], ['id' => $row['id']]);
                Logger::decision('mapping_' . $action, 'mapping', (int) $row['id'], ['from' => $row['status'], 'to' => $st, 'software' => $row['sample_name'],
                    'cpe' => $row['vendor'] . ':' . $row['product'], 'comment' => $comment, 'bulk' => count($ids) > 1]);
                $n++;
            }
        }
        Session::addMessageAfterRedirect(htmlescape(sprintf(__('%d décision(s) enregistrée(s). Appliquées à la prochaine analyse.', 'vulnwatch'), $n)), false, $n > 0 ? INFO : WARNING);
        Html::back();
    }
    Session::addMessageAfterRedirect(__('Décision enregistrée. Elle sera appliquée à la prochaine analyse.', 'vulnwatch'));
    Html::back();
}

Ui::header(__('Associations logiciel → produit', 'vulnwatch'), 'mapping');
$status = in_array($_GET['status'] ?? '', ['proposed', 'auto', 'validated', 'rejected', 'ai', 'unmapped', 'exchange'], true) ? $_GET['status'] : 'proposed';
$canUpdate = Session::haveRight('plugin_vulnwatch_config', UPDATE);
echo "<div class='container-fluid'><p class='small text-muted'>" . (\GlpiPlugin\Vulnwatch\Config::get('proposed_mappings_alert') === '1'
    ? __('Les associations « proposées » produisent uniquement des résultats « À vérifier ». Une décision (valider/rejeter) est conservée et réutilisée par toutes les analyses suivantes.', 'vulnwatch')
    : __('Les associations « proposées » ne produisent aucune alerte tant qu\'elles ne sont pas validées. Une décision (valider/rejeter) est conservée et réutilisée par toutes les analyses suivantes.', 'vulnwatch')) . '</p>';
echo "<div class='btn-group mb-2'>";
$nAi = (int) $DB->request(['COUNT' => 'c', 'FROM' => $T, 'WHERE' => ['status' => ['proposed', 'auto'], 'NOT' => ['ai_verdict' => '']]])->current()['c'];
foreach (['proposed' => __('Proposées (ambiguës)', 'vulnwatch'), 'auto' => __('Automatiques', 'vulnwatch'), 'validated' => __('Validées', 'vulnwatch'), 'rejected' => __('Rejetées', 'vulnwatch'), 'ai' => sprintf(__("Avis de l'IA (%d)", 'vulnwatch'), $nAi), 'unmapped' => __('Non reconnus', 'vulnwatch'), 'exchange' => __('Import / export', 'vulnwatch')] as $k => $l) {
    echo "<a class='btn btn-sm " . ($k === $status ? 'btn-primary' : 'btn-outline-primary') . "' href='" . Ui::e(Menu::url('mapping.php', ['status' => $k])) . "'>" . Ui::e($l) . '</a>';
}
echo '</div>';
echo "<p class='small text-muted'>" . Ui::e(sprintf(__('Dictionnaire du plugin : %1$d produits vérifiés dans la NVD (version %2$s).', 'vulnwatch'), Dictionary::count(), Dictionary::version())) . '</p>';

if ($status === 'unmapped') {
    $rows = MappingExchange::unmapped();
    echo "<p>" . __('Logiciels installés sans produit reconnu, du plus répandu au moins répandu. Ils ne sont pas analysés. Les pilotes, runtimes, correctifs KB et logiciels sans données publiques sont exclus de cette liste.', 'vulnwatch') . '</p>';
    echo "<table class='table table-sm align-middle'><thead><tr><th>" . __('Logiciel', 'vulnwatch') . "</th><th>" . __('Éditeur', 'vulnwatch') . "</th><th>" . __('Versions vues', 'vulnwatch') . "</th><th>" . __('Actifs', 'vulnwatch') . "</th>" . ($canUpdate ? '<th>' . __('Associer à un produit CPE (vendor / product)', 'vulnwatch') . '</th>' : '') . '</tr></thead><tbody>';
    foreach ($rows as $u) {
        $vers = $u['versions'] ?? [];
        echo '<tr><td>' . Ui::e($u['name']) . " <span class='small text-muted'>(" . Ui::e($u['name_norm']) . ')</span></td><td>' . Ui::e($u['manufacturer']) . "</td><td class='small'>"
            . Ui::e(implode(', ', array_slice($vers, 0, 6)) . (count($vers) > 6 ? ' …' : '')) . '</td><td>' . (int) $u['assets'] . '</td>';
        if ($canUpdate) {
            echo "<td><form method='post' action='" . Ui::e(Menu::url('mapping.php')) . "' class='d-flex gap-1'>"
                . Html::hidden('software_name', ['value' => $u['name']]) . Html::hidden('manufacturer', ['value' => $u['manufacturer']])
                . "<input class='form-control form-control-sm' name='vendor' placeholder='vendor' required><input class='form-control form-control-sm' name='product' placeholder='product' required>"
                . "<button class='btn btn-sm btn-outline-primary' name='mapping_action' value='add'>Associer</button>";
            Html::closeForm();
            echo '</td>';
        }
        echo '</tr>';
    }
    if ($rows === []) {
        echo "<tr><td colspan='5' class='text-muted'>" . __('Tous les logiciels installés sont reconnus ou classés.', 'vulnwatch') . '</td></tr>';
    }
    echo "</tbody></table><p class='small text-muted'>" . __('Le nom du produit CPE se trouve sur nvd.nist.gov (recherche « CPE ») : par exemple videolan / vlc_media_player.', 'vulnwatch') . '</p></div>';
    Html::footer();
    return;
}

if ($status === 'exchange') {
    $nDec = (int) $DB->request(['COUNT' => 'c', 'FROM' => $T, 'WHERE' => ['status' => ['validated', 'rejected']]])->current()['c'];
    echo '<h3>' . __('Exporter', 'vulnwatch') . "</h3><p>" . Ui::e(sprintf(__('%d décision(s) (validées et rejetées) dans un fichier JSON, à importer sur une autre instance GLPI. Le fichier ne contient que des noms de logiciels et des produits CPE : aucune machine, entité ou personne.', 'vulnwatch'), $nDec)) . '</p>';
    echo "<a class='btn btn-outline-primary me-2' href='" . Ui::e(Menu::url('mapping.php', ['export' => 1])) . "'><i class='ti ti-download me-1'></i>" . __('Décisions validées et rejetées', 'vulnwatch') . '</a>';
    echo "<a class='btn btn-outline-secondary' href='" . Ui::e(Menu::url('mapping.php', ['export' => 1, 'with_auto' => 1])) . "'>" . __('Avec les associations automatiques', 'vulnwatch') . '</a>';
    if ($canUpdate) {
        echo '<h3 class=\'mt-4\'>' . __('Importer', 'vulnwatch') . '</h3>';
        echo "<form method='post' enctype='multipart/form-data' action='" . Ui::e(Menu::url('mapping.php')) . "' class='d-flex flex-wrap gap-2 align-items-center'>"
            . "<input type='file' name='mappings_file' accept='.json,application/json' class='form-control w-auto' required>"
            . "<label class='form-check'><input class='form-check-input' type='checkbox' name='overwrite' value='1'> " . __('Remplacer aussi les décisions locales contraires', 'vulnwatch') . '</label>'
            . "<button class='btn btn-primary' name='import_mappings' value='1'><i class='ti ti-upload me-1'></i>" . __('Importer', 'vulnwatch') . '</button>';
        Html::closeForm();
        echo "<p class='small text-muted mt-1'>" . __('Par défaut, une décision prise sur cette instance (validée ou rejetée) n\'est jamais remplacée. Chaque import est inscrit au journal des décisions.', 'vulnwatch') . '</p>';
    }
    echo '</div>';
    Html::footer();
    return;
}

if ($status === 'ai') {
    echo "<p class='small text-muted'>" . __("Avis donnés par un assistant IA (plugin GLPI MCP) sur des associations en attente. Un avis n'est pas une décision : l'association reste proposée ou automatique tant qu'une personne ne l'a pas validée ou rejetée ici.", 'vulnwatch') . '</p>';
}
// Filtre texte : cibler un lot (ex. « sql server », « microsoft:.net ») puis tout cocher
$q = trim((string) ($_GET['q'] ?? ''));
echo "<form method='get' action='" . Ui::e(Menu::url('mapping.php')) . "' class='d-flex gap-2 mb-2'>" . Html::hidden('status', ['value' => $status])
    . "<input class='form-control form-control-sm' style='max-width:24rem' name='q' value='" . Ui::e($q) . "' placeholder='" . Ui::e(__('Filtrer : logiciel, éditeur ou produit CPE', 'vulnwatch')) . "'>"
    . "<button class='btn btn-sm btn-outline-secondary'>" . __('Filtrer', 'vulnwatch') . '</button></form>';
$where = $status === 'ai' ? ['status' => ['proposed', 'auto'], 'NOT' => ['ai_verdict' => '']] : ['status' => $status];
if ($q !== '') {
    $like = '%' . str_replace(['%', '_'], ['\\%', '\\_'], mb_strtolower($q)) . '%';
    $or = [['name_norm' => ['LIKE', $like]], ['sample_name' => ['LIKE', $like]], ['sample_manufacturer' => ['LIKE', $like]], ['vendor' => ['LIKE', $like]], ['product' => ['LIKE', $like]]];
    if (str_contains($q, ':')) {
        // « microsoft:.net » : éditeur exact + début du produit
        [$qv, $qp] = explode(':', mb_strtolower($q), 2);
        $or[] = ['vendor' => $qv, 'product' => ['LIKE', str_replace(['%', '_'], ['\\%', '\\_'], $qp) . '%']];
    }
    $where[] = ['OR' => $or];
}
$rowsM = iterator_to_array($DB->request(['FROM' => $T, 'WHERE' => $where, 'ORDER' => $status === 'ai' ? 'ai_date DESC' : 'sample_name', 'LIMIT' => 1000]), false);
if ($canUpdate) {
    echo "<form method='post' action='" . Ui::e(Menu::url('mapping.php')) . "'>";
    echo "<div class='d-flex flex-wrap gap-2 align-items-center p-2 mb-2 border rounded bg-light sticky-top'>"
        . "<strong id='vw-sel'>0</strong>&nbsp;" . __('sélectionnée(s)', 'vulnwatch')
        . "<input class='form-control form-control-sm' style='max-width:22rem' name='bulk_comment' placeholder='" . Ui::e(__('Motif commun (ex. composant SSRS, pas SharePoint)', 'vulnwatch')) . "'>"
        . ($status !== 'validated' ? "<button class='btn btn-sm btn-success' name='mapping_action' value='validate' onclick=\"return vwBulk('valider')\">" . __('Valider la sélection', 'vulnwatch') . '</button>' : '')
        . ($status !== 'rejected' ? "<button class='btn btn-sm btn-danger' name='mapping_action' value='reject' onclick=\"return vwBulk('rejeter')\">" . __('Rejeter la sélection', 'vulnwatch') . '</button>' : '')
        . (in_array($status, ['validated', 'rejected'], true) ? "<button class='btn btn-sm btn-outline-secondary' name='mapping_action' value='reset' onclick=\"return vwBulk('remettre en proposé')\">" . __('Annuler les décisions', 'vulnwatch') . '</button>' : '')
        . '</div>';
}
echo "<table class='table table-sm'><thead><tr>" . ($canUpdate ? "<th><input type='checkbox' class='form-check-input' id='vw-all' title='" . Ui::e(__('Tout cocher (lignes affichées)', 'vulnwatch')) . "'></th>" : '')
    . "<th>" . __('Logiciel (exemple)', 'vulnwatch') . "</th><th>" . __('Éditeur', 'vulnwatch') . "</th><th>" . __('Produit CPE', 'vulnwatch') . "</th><th>" . __('Confiance', 'vulnwatch') . "</th><th>" . __('Raison', 'vulnwatch') . "</th><th>Avis de l'IA</th><th>" . __('Décision', 'vulnwatch') . "</th>" . ($canUpdate ? '<th></th>' : '') . '</tr></thead><tbody>';
foreach ($rowsM as $m) {
    $id = (int) $m['id'];
    $aiCell = ($m['ai_verdict'] ?? '') === '' ? '—'
        : Ui::badge($m['ai_verdict'] === 'accept' ? __("D'accord", 'vulnwatch') : __('Rejet suggéré', 'vulnwatch'), $m['ai_verdict'] === 'accept' ? 'bg-success' : 'bg-danger')
            . ' ' . Ui::e($m['ai_reason']) . " <span class='text-muted'>(" . Ui::e(trim(($m['ai_users_id'] ? getUserName((int) $m['ai_users_id']) : '') . ' — ' . $m['ai_client'] . ' — ' . $m['ai_date'], ' —')) . ')</span>';
    echo '<tr>' . ($canUpdate ? "<td><input type='checkbox' class='form-check-input vw-row' name='ids[]' value='$id'></td>" : '')
        . '<td>' . Ui::e($m['sample_name']) . ' <span class="small text-muted">(' . Ui::e($m['name_norm']) . ')</span></td><td>' . Ui::e($m['sample_manufacturer']) . '</td><td><code>'
        . Ui::e($m['vendor'] . ':' . $m['product']) . '</code></td><td>' . Ui::confidence((int) $m['confidence']) . '</td><td class="small">' . Ui::e($m['reason']) . '</td><td class="small">' . $aiCell . '</td><td class="small">'
        . ($m['users_id'] ? Ui::e(getUserName((int) $m['users_id']) . ' — ' . $m['date_decision'] . ($m['comment'] ? ' — ' . $m['comment'] : '')) : '—') . '</td>';
    if ($canUpdate) {
        echo "<td><div class='d-flex gap-1'><input class='form-control form-control-sm' name='comment[$id]' placeholder='Motif'>"
            . ($m['status'] !== 'validated' ? "<button class='btn btn-sm btn-outline-success' name='mapping_action' value='validate:$id'>Valider</button>" : '')
            . ($m['status'] !== 'rejected' ? "<button class='btn btn-sm btn-outline-danger' name='mapping_action' value='reject:$id'>Rejeter</button>" : '')
            . (in_array($m['status'], ['validated', 'rejected'], true) ? "<button class='btn btn-sm btn-outline-secondary' name='mapping_action' value='reset:$id'>Annuler la décision</button>" : '')
            . '</div></td>';
    }
    echo '</tr>';
}
echo '</tbody></table>';
if (count($rowsM) === 1000) {
    echo "<p class='small text-muted'>" . __('1000 premières lignes affichées : utilisez le filtre pour cibler un lot.', 'vulnwatch') . '</p>';
}
if ($canUpdate) {
    Html::closeForm();
    echo Html::scriptBlock(<<<'JS'
        (function () {
            const rows = () => document.querySelectorAll('.vw-row');
            const count = () => { document.getElementById('vw-sel').textContent = [...rows()].filter(c => c.checked).length; };
            document.getElementById('vw-all')?.addEventListener('change', e => { rows().forEach(c => { c.checked = e.target.checked; }); count(); });
            rows().forEach(c => c.addEventListener('change', count));
            window.vwBulk = (verb) => {
                const n = [...rows()].filter(c => c.checked).length;
                if (n === 0) { alert('Cochez au moins une association.'); return false; }
                return confirm(verb.charAt(0).toUpperCase() + verb.slice(1) + ' ' + n + ' association(s) ? Les résultats changeront à la prochaine analyse.');
            };
        })();
        JS);
}
if ($canUpdate) {
    echo '<h3>' . __('Ajouter une association manuelle', 'vulnwatch') . "</h3><form method='post' action='" . Ui::e(Menu::url('mapping.php')) . "' class='d-flex gap-2'>"
        . "<input class='form-control' name='software_name' placeholder='" . __('Nom inventorié', 'vulnwatch') . "' required><input class='form-control' name='manufacturer' placeholder='" . __('Éditeur inventorié', 'vulnwatch') . "'>"
        . "<input class='form-control' name='vendor' placeholder='" . __('vendor CPE', 'vulnwatch') . "' required><input class='form-control' name='product' placeholder='" . __('product CPE', 'vulnwatch') . "' required>"
        . "<button class='btn btn-primary' name='mapping_action' value='add'>Ajouter</button>";
    Html::closeForm();
}
echo '</div>';
Html::footer();
