<?php

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Eol;
use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Ui;

Session::checkRight(Menu::$rightname, READ);
Ui::header(__('Fins de vie', 'vulnwatch'), 'eol');
/** @var DBmysql $DB */
global $DB;

echo "<div class='container-fluid'>";
echo "<p class='text-muted'>" . __('Systèmes et logiciels dont l\'éditeur ne fournit plus de correctifs de sécurité, ou plus dans les 6 prochains mois. C\'est un risque même sans CVE connue. Source : endoflife.date, pour une liste figée de produits (rien ne sort du parc).', 'vulnwatch') . '</p>';
if (!Config::getBool('eol_enabled')) {
    echo "<div class='alert alert-info'>" . __('Source désactivée dans la configuration.', 'vulnwatch') . '</div>';
}
$loaded = (int) $DB->request(['COUNT' => 'c', 'FROM' => Eol::PRODUCTS, 'WHERE' => ['status' => 'ok']])->current()['c'];
if ($loaded === 0) {
    echo "<div class='alert alert-warning'>" . __('Données de fin de vie pas encore téléchargées : elles arrivent avec la prochaine collecte, puis la prochaine analyse.', 'vulnwatch') . '</div>';
}

$rows = Eol::summary();
$sel = isset($_GET['p'], $_GET['r']) ? [(string) $_GET['p'], (string) $_GET['r']] : null;
foreach (['os' => __('Systèmes', 'vulnwatch'), 'software' => __('Logiciels', 'vulnwatch')] as $kind => $title) {
    $list = array_values(array_filter($rows, static fn($r) => $r['kind'] === $kind));
    echo "<div class='card mb-3'><div class='card-header'><h3 class='card-title'>" . Ui::e($title) . '</h3></div>';
    if ($list === []) {
        echo "<div class='card-body text-muted small'>" . __('Rien en fin de vie dans votre périmètre.', 'vulnwatch') . '</div></div>';
        continue;
    }
    echo "<div class='table-responsive'><table class='table table-sm table-hover align-middle mb-0'><thead><tr><th>" . __('Produit', 'vulnwatch') . "</th><th>" . __('Version', 'vulnwatch') . "</th><th>" . __('État', 'vulnwatch') . "</th><th>" . __('Dernière version de la branche', 'vulnwatch') . "</th><th>" . __('Actifs', 'vulnwatch') . "</th></tr></thead><tbody>";
    foreach ($list as $r) {
        $state = $r['is_eol']
            ? Ui::badge(__('plus de correctifs', 'vulnwatch') . ($r['eol_date'] ? ' ' . __('depuis le', 'vulnwatch') . ' ' . Html::convDate($r['eol_date']) : ''), 'bg-danger')
            : Ui::badge(__('fin le', 'vulnwatch') . ' ' . Html::convDate($r['eol_date']), 'bg-warning text-dark');
        $link = Menu::url('eol.php', ['p' => $r['product'], 'r' => $r['release_name']]);
        echo '<tr><td>' . Ui::e($r['product']) . '</td><td>' . Ui::e($r['release_label'] ?: $r['release_name']) . '</td><td>' . $state . '</td><td>' . Ui::e($r['latest'] ?? '—')
            . "</td><td><a href='" . Ui::e($link) . "'><strong>" . (int) $r['assets'] . '</strong> ' . __('voir', 'vulnwatch') . '</a></td></tr>';
        if ($sel === [$r['product'], $r['release_name']]) {
            echo "<tr><td colspan='5' class='bg-light'><ul class='small mb-0'>";
            $assets = $DB->request(['FROM' => Eol::ITEMS . ' AS i', 'WHERE' => ['product' => $r['product'], 'release_name' => $r['release_name'], Ui::entityCriteria('i')],
                'ORDER' => ['itemtype', 'items_id'], 'LIMIT' => 500]);
            $seen = [];
            foreach ($assets as $a) {
                $k = $a['itemtype'] . '|' . $a['items_id'];
                if (isset($seen[$k])) {
                    continue;
                }
                $seen[$k] = true;
                echo '<li>' . Ui::itemLink($a['itemtype'], (int) $a['items_id']) . ' — ' . Ui::e($a['software'] . ' ' . $a['version']) . '</li>';
            }
            echo '</ul></td></tr>';
        }
    }
    echo '</tbody></table></div></div>';
}
echo '</div>';
Html::footer();
