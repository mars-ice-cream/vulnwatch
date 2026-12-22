<?php

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Cron;
use GlpiPlugin\Vulnwatch\Logger;
use GlpiPlugin\Vulnwatch\Menu;
use GlpiPlugin\Vulnwatch\Ui;

/** @var DBmysql $DB */
global $DB;
Session::checkRight('plugin_vulnwatch_config', READ);

if (!empty($_POST)) {
    Session::checkRight('plugin_vulnwatch_config', UPDATE);
    if (isset($_POST['save_config'])) {
        $in = array_intersect_key($_POST, Config::DEFAULTS);
        unset($in['official_feeds_seeded'], $in['nvd_last_sync'], $in['nvd_incr_window_end'], $in['nvd_incr_index'], $in['kev_last_sync'], $in['kev_last_error'],
            $in['epss_last_error'], $in['alerts_initialized'], $in['secrets_encrypted']);
        foreach (['nvd_enabled', 'kev_enabled', 'kev_track_all', 'eol_enabled', 'nvd_product_scan', 'epss_enabled', 'cve5_enabled', 'distro_enabled', 'msrc_enabled', 'verify_enabled', 'attest_require_validation', 'maintenance_optimize', 'proposed_mappings_alert', 'latest_version_only'] as $b) {
            $in[$b] = !empty($_POST[$b]) ? '1' : '0';
        }
        foreach (Config::SECRETS as $secret) {
            if (($in[$secret] ?? '') === '********') {
                unset($in[$secret]); // inchangé
            }
        }
        $in['kev_name_hints'] = ($in['kev_name_hints'] ?? '') === 'hide' ? 'hide' : 'show';
        $in['nvd_mode'] = in_array($in['nvd_mode'] ?? '', ['referenced', 'incremental'], true) ? $in['nvd_mode'] : 'referenced';
        $in['stale_days'] = (string) max(1, min(365, (int) ($in['stale_days'] ?? 30)));
        $in['nvd_product_source'] = ($in['nvd_product_source'] ?? '') === 'inventory' ? 'inventory' : 'dictionary';
        $in['nvd_product_refresh_days'] = (string) max(1, min(90, (int) ($in['nvd_product_refresh_days'] ?? 7)));
        $in['verify_timeout'] = (string) max(5, min(1440, (int) ($in['verify_timeout'] ?? 120)));
        $in['attest_max_days'] = (string) max(1, min(365, (int) ($in['attest_max_days'] ?? 90)));
        foreach (['retention_history_months' => [3, 120, 13], 'retention_alerts_months' => [1, 120, 6], 'retention_bulletins_months' => [1, 120, 12], 'retention_logs_months' => [6, 240, 36]] as $k => [$lo, $hi, $def]) {
            $in[$k] = (string) max($lo, min($hi, (int) ($in[$k] ?? $def)));
        }
        $in['exclude_stale_days'] = (string) max(0, min(3650, (int) ($in['exclude_stale_days'] ?? 0)));
        $in['exclude_states'] = implode(',', array_unique(array_filter(array_map('intval', (array) ($_POST['exclude_states_list'] ?? [])), static fn($i) => $i > 0)));
        unset($in['maintenance_last_run'], $in['maintenance_last_stats'], $in['run_request_collect'], $in['run_request_analyze'], $in['run_request_maintenance'], $in['analyze_last_run']);
        $in['verify_agent_ports'] = implode(',', array_unique(array_filter(array_map('intval', preg_split('/[\s,;]+/', (string) ($in['verify_agent_ports'] ?? '62354')) ?: []), static fn($p) => $p > 0 && $p < 65536))) ?: '62354';
        // Réseaux d'agents : CIDR valides uniquement ; « 0.0.0.0/0 » et « ::/0 » refusés (tout Internet)
        $nets = [];
        foreach (preg_split('/[\s,;]+/', (string) ($in['verify_agent_networks'] ?? '')) ?: [] as $c) {
            [$ip, $bits] = array_pad(explode('/', $c, 2), 2, null);
            $bin = @inet_pton((string) $ip);
            if ($bin !== false && $bits !== null && ctype_digit($bits) && (int) $bits >= 8 && (int) $bits <= strlen($bin) * 8) {
                $nets[] = $ip . '/' . (int) $bits;
            }
        }
        $in['verify_agent_networks'] = implode("\n", array_unique($nets));
        $in['http_timeout'] = (string) max(3, min(120, (int) ($in['http_timeout'] ?? 20)));
        $in['http_max_bytes'] = (string) max(65536, min(52428800, (int) ($in['http_max_bytes'] ?? 5242880)));
        $in['http_allowed_ports'] = implode(',', array_filter(array_map('intval', explode(',', (string) ($in['http_allowed_ports'] ?? '80,443'))), static fn($p) => $p > 0 && $p < 65536));
        Config::set($in);
        Logger::decision('config_update', 'config', 0, array_diff_key($in, array_flip(Config::SECRETS)));
        Session::addMessageAfterRedirect(__('Configuration enregistrée.', 'vulnwatch'));
    } elseif (isset($_POST['run_maintenance'])) {
        $state = Cron::requestRun('maintenance');
        Session::addMessageAfterRedirect(htmlescape($state === \CronTask::STATE_DISABLE || $state === null
            ? __("L'action automatique vulnwatchVerify, qui prend en charge les demandes manuelles, est désactivée : activez-la dans Configuration > Actions automatiques.", 'vulnwatch')
            : __("Entretien demandé : il démarre dans les 2 minutes. La reconstruction d'une table la bloque en écriture quelques minutes : à éviter en pleine journée sur un gros parc.", 'vulnwatch')));
    } elseif (isset($_POST['run_collect']) || isset($_POST['run_analyze'])) {
        // Jamais dans la requête web : programmé pour le prochain passage du cron de GLPI
        $analyze = isset($_POST['run_analyze']);
        $state = Cron::requestRun($analyze ? 'analyze' : 'collect');
        if ($state === \CronTask::STATE_DISABLE || $state === null) {
            Session::addMessageAfterRedirect(htmlescape(__("L'action automatique vulnwatchVerify, qui prend en charge les demandes manuelles, est désactivée : activez-la dans Configuration > Actions automatiques.", 'vulnwatch')), false, WARNING);
        } else {
            Session::addMessageAfterRedirect(htmlescape(($analyze ? __('Analyse demandée : elle démarre dans les 2 minutes (action automatique vulnwatchVerify), même en journée. Résultat dans le journal vulnwatch.log.', 'vulnwatch')
                : __('Collecte demandée : elle démarre dans les 2 minutes (action automatique vulnwatchVerify).', 'vulnwatch'))
                . ' ' . __('Sur un très gros parc : php bin/console plugins:vulnwatch:run', 'vulnwatch')));
        }
    }
    Html::back();
}

Ui::header(__('Configuration VulnWatch', 'vulnwatch'), 'config');
$canEdit = Session::haveRight('plugin_vulnwatch_config', UPDATE);
$v = static fn($k) => Ui::e(Config::get($k));
$chk = static fn($k) => Config::getBool($k) ? ' checked' : '';
echo "<div class='container-fluid'><form method='post' action='" . Ui::e(Menu::url('config.php')) . "'>";
$t = static fn(string $s): string => Ui::e(__($s, 'vulnwatch'));
$hint = static fn(string $s): string => "<br><span class='small text-muted'>" . Ui::e(__($s, 'vulnwatch')) . '</span>';
$box = static fn(string $k) => "<input type='checkbox' class='form-check-input' name='$k' value='1'{$chk($k)}>";
$txt = static fn(string $k, string $type = 'text') => "<input class='form-control' type='$type' name='$k' value='{$v($k)}'>";
$row = static fn(string $label, string $field, string $extra = '') => "<tr><td>$label$extra</td><td>$field</td></tr>";
$masked = static fn(string $k, string $ph = '') => "<input class='form-control' name='$k' value='" . (Config::get($k) !== '' ? '********' : '') . "'" . ($ph !== '' ? " placeholder='" . Ui::e($ph) . "'" : '') . " autocomplete='off'>";
echo '<h3>' . $t('Sources') . "</h3><table class='table table-sm w-auto'>";
echo $row($t('NVD activée'), $box('nvd_enabled'));
echo $row($t("Clé d'API NVD (facultative, augmente le débit)"), $masked('nvd_api_key'));
echo $row($t('Mode NVD'), "<select class='form-select' name='nvd_mode'><option value='referenced'" . (Config::get('nvd_mode') === 'referenced' ? ' selected' : '') . '>' . $t('CVE citées par les flux ou ajoutées (par identifiant)') . "</option><option value='incremental'" . (Config::get('nvd_mode') === 'incremental' ? ' selected' : '') . '>' . $t('Toutes les CVE modifiées (par dates)') . '</option></select>');
echo $row($t("URL de l'API NVD (miroir interne possible)"), $txt('nvd_url'));
echo $row($t('Lot NVD par exécution'), $txt('nvd_batch_size', 'number'));
echo $row($t('CISA KEV activé'), $box('kev_enabled') . " <span class='small'>" . $t('dernière synchro :') . " {$v('kev_last_sync')} {$v('kev_last_error')}</span>");
echo $row($t('Suivre toutes les CVE KEV (pas seulement celles déjà connues)'), $box('kev_track_all'));
echo $row('<strong>' . $t('Fins de vie (endoflife.date)') . '</strong>', $box('eol_enabled'), "<br><span class='small text-muted'>" . Ui::e(sprintf(__('Signale les systèmes et logiciels qui ne reçoivent plus de correctifs (Windows 10, Java 8, PHP 7.4…). Liste figée de %d produits, la même pour tous : rien ne sort du parc.', 'vulnwatch'), count(\GlpiPlugin\Vulnwatch\Eol::slugs()))) . '</span>');
$nDict = count(\GlpiPlugin\Vulnwatch\Matching\Dictionary::cpes());
$srcSel = static fn(string $k) => Config::get('nvd_product_source') === $k || ($k === 'dictionary' && Config::get('nvd_product_source') !== 'inventory') ? ' checked' : '';
echo $row('<strong>' . $t('Toutes les CVE des produits suivis') . '</strong>', $box('nvd_product_scan'), $hint("Part des produits plutôt que de l'actualité : une vieille faille que personne ne cite remonte quand même. Une clé d'API NVD est vivement conseillée."));
echo $row($t('Produits interrogés'),
    "<label class='d-block'><input type='radio' class='form-check-input me-1' name='nvd_product_source' value='dictionary'{$srcSel('dictionary')}> <strong>" . $t('Dictionnaire du plugin') . '</strong> ' . Ui::e(sprintf(__('(%d produits, liste figée, la même pour tous)', 'vulnwatch'), $nDict)) . " — <span class='text-success'>" . $t('ne révèle rien de votre parc') . '</span>' . $t(', mais ne couvre que ces produits') . '</label>'
    . "<label class='d-block'><input type='radio' class='form-check-input me-1' name='nvd_product_source' value='inventory'{$srcSel('inventory')}> <strong>" . $t('Produits reconnus dans le parc') . '</strong> ' . Ui::e(sprintf(__("(%d aujourd'hui)", 'vulnwatch'), count(\GlpiPlugin\Vulnwatch\Source\NvdProductConnector::productsFromInventory()))) . ' — ' . $t('couvre tout ce qui est reconnu, mais') . " <span class='text-danger'>" . $t('la NVD reçoit la liste de ces produits') . '</span> ' . $t('(sans version, machine ni entité)') . '</label>');
echo $row($t('Rafraîchissement par produit (jours)'), $txt('nvd_product_refresh_days', 'number'));
echo $row($t('URL du catalogue KEV'), $txt('kev_url'));
echo $row($t("EPSS (FIRST) : probabilité d'exploitation"), $box('epss_enabled') . " <span class='small text-danger'>{$v('epss_last_error')}</span>");
echo $row($t("URL de l'API EPSS"), $txt('epss_url'));
echo $row($t("CVE.org (éditeur/CNA et CISA Vulnrichment) quand la NVD n'a pas encore analysé"), $box('cve5_enabled'));
echo $row($t("URL de l'API CVE Services"), $txt('cve5_url'));
echo $row($t('Avis des distributions Linux (Debian, Ubuntu, Red Hat et dérivées)'), $box('distro_enabled'), $hint("interrogés seulement pour les distributions présentes dans l'inventaire"));
echo $row($t("URL de l'API OSV (Debian, Ubuntu)"), $txt('osv_url'));
echo $row($t("URL de l'API Red Hat Security Data"), $txt('redhat_url'));
echo $row($t('Bulletins Microsoft : correctifs de Windows (build corrigé, KB)'), $box('msrc_enabled'), $hint('interrogés seulement pour les CVE Windows et si des postes Windows sont inventoriés'));
echo $row($t('URL des avis CSAF Microsoft'), $txt('msrc_url'));
echo '</table><h3>' . $t('Analyse') . "</h3><table class='table table-sm w-auto'>";
echo $row($t('Inventaire considéré comme ancien après (jours)'), $txt('stale_days', 'number'));
echo $row($t('Plusieurs versions du même logiciel sur un poste : ne suivre que la plus récente'), $box('latest_version_only'), $hint("coché (conseillé) : une ancienne installation restée dans l'inventaire à côté d'une plus récente ne donne ni faille ni fin de vie ; Java, .NET, Python, Visual C++… gardent la plus récente de chaque branche (installées côte à côte)"));
echo $row($t('Indices par le nom (faille exploitée CISA KEV sans versions publiées)'), "<select class='form-select' name='kev_name_hints'><option value='show'" . (Config::get('kev_name_hints') !== 'hide' ? ' selected' : '') . '>' . $t('Affichés à part, en priorité P4') . "</option><option value='hide'" . (Config::get('kev_name_hints') === 'hide' ? ' selected' : '') . '>' . $t('Masqués (non produits)') . '</option></select>',
    $hint("seulement pour une faille de moins de 2 ans déjà consultée sans résultat à la NVD et à CVE.org ; jamais pour un composant de Windows ni un paquet d'une distribution Linux"));
echo $row($t('Associations seulement « proposées » : produire des alertes « à vérifier »'), $box('proposed_mappings_alert'), $hint("décoché (conseillé) : seules les associations automatiques sûres et celles validées par une personne produisent des alertes ; les proposées attendent leur validation dans Associations"));
echo $row($t('Exclure les actifs sans inventaire depuis (jours, 0 = jamais)'), $txt('exclude_stale_days', 'number'), $hint("postes éteints, sortis du parc ou archivés : ils ne produisent plus d'alerte et sont listés à part ci-dessous"));
$stOpts = '';
$exSt = \GlpiPlugin\Vulnwatch\Inventory::excludedStates();
global $DB;
foreach ($DB->request(['SELECT' => ['id', 'completename'], 'FROM' => 'glpi_states', 'ORDER' => 'completename']) as $st) {
    $stOpts .= "<label class='d-block'><input type='checkbox' class='form-check-input me-1' name='exclude_states_list[]' value='" . (int) $st['id'] . "'"
        . (in_array((int) $st['id'], $exSt, true) ? ' checked' : '') . '> ' . Ui::e((string) $st['completename']) . '</label>';
}
echo $row($t('Exclure les actifs ayant le statut GLPI'), $stOpts !== '' ? $stOpts : "<span class='text-muted small'>" . $t('aucun statut défini dans GLPI (Configuration > Intitulés > Statuts des éléments)') . '</span>',
    $hint('par exemple : archivé, rebut, en stock, conteneur'));

$excluded = \GlpiPlugin\Vulnwatch\Inventory::excludedAssets(1000);
if ($excluded !== []) {
    echo "<tr><td colspan='2'><details><summary>" . Ui::e(sprintf(__('%d actif(s) exclu(s) de l\'analyse', 'vulnwatch'), count($excluded))) . "</summary><table class='table table-sm small'><thead><tr><th>"
        . $t('Actif') . '</th><th>' . $t('Statut') . '</th><th>' . $t('Dernier inventaire') . '</th></tr></thead><tbody>';
    foreach ($excluded as $x) {
        echo '<tr><td>' . Ui::itemLink($x['itemtype'], $x['id']) . '</td><td>' . Ui::e($x['state']) . '</td><td>' . Ui::e($x['last_inventory_update'] ? Html::convDateTime($x['last_inventory_update']) : '—') . '</td></tr>';
    }
    echo '</tbody></table></details></td></tr>';
}
echo '</table><h3>' . $t('Vérification des campagnes') . "</h3><p class='small'>"
    . $t("Quand un ticket de campagne passe en « Résolu », VulnWatch demande un inventaire immédiat aux agents des postes concernés (comme le bouton « Forcer l'inventaire » de GLPI), relance l'analyse, puis clôt le ticket si tout est corrigé ou le remet en cours avec la liste de ce qui reste.") . ' '
    . $t('Côté agent : serveur HTTP actif (port 62354 par défaut), joignable depuis le serveur GLPI, et adresse du serveur GLPI dans httpd-trust.') . ' '
    . $t("Nécessite l'action automatique vulnwatchVerify (toutes les 2 minutes).") . "</p><table class='table table-sm w-auto'>";
echo $row($t('Vérifier les tickets de campagne au passage en « Résolu »'), $box('verify_enabled'));
echo $row($t("Ports d'agent autorisés"), $txt('verify_agent_ports'), $hint("l'adresse et le port d'un agent viennent du poste lui-même : VulnWatch n'appelle que ces ports"));
echo $row($t('Réseaux des postes (CIDR, un par ligne)'), "<textarea class='form-control' name='verify_agent_networks' rows='3'>{$v('verify_agent_networks')}</textarea>", $hint("VulnWatch n'appelle un agent que si son IP est dans ces réseaux ; jamais de lien local ni de proxy"));
echo $row($t('Correction déclarée : validation par une seconde personne'), $box('attest_require_validation'));
echo $row($t('Correction déclarée : durée maximale (jours)'), $txt('attest_max_days', 'number'));
echo $row($t('Attente maximale des inventaires (minutes)'), $txt('verify_timeout', 'number'), $hint('passé ce délai, les postes sans nouvel inventaire comptent comme non vérifiés'));
echo '</table><h3>' . $t('Sécurité des récupérations') . "</h3><table class='table table-sm w-auto'>";
echo $row($t('Délai maximal (s)'), $txt('http_timeout', 'number'));
echo $row($t('Taille maximale (octets)'), $txt('http_max_bytes', 'number'));
echo $row($t('Ports autorisés'), $txt('http_allowed_ports'));
echo $row($t('Sources internes explicitement autorisées'), "<textarea class='form-control' name='http_internal_allowlist' rows='3'>{$v('http_internal_allowlist')}</textarea>", $hint("un nom d'hôte, une IP ou un CIDR par ligne ; tout le reste du réseau interne est refusé (SSRF)"));
echo $row($t('Proxy sortant (facultatif)'), $masked('http_proxy', 'http://proxy:3128'), $hint("chiffré en base ; avec un proxy, c'est lui qui résout les noms : la protection contre le DNS rebinding ne s'applique plus"));
echo '</table>';
// Entretien de la base
echo '<h3>' . $t('Entretien de la base') . "</h3><p class='small'>"
    . $t("Chaque semaine, la nuit (action automatique vulnwatchMaintenance), VulnWatch supprime les résultats inutiles et l'historique ancien, puis reconstruit les tables où beaucoup de place s'est libérée : supprimer des lignes ne réduit pas les fichiers de la base, seule la reconstruction le fait.") . '</p>';
echo "<table class='table table-sm w-auto'>";
echo $row($t("Historique clos des actifs (corrigé, désinstallé…) gardé (mois)"), $txt('retention_history_months', 'number'), $hint("au moins 13 pour des statistiques justes sur 12 mois ; les acceptations de risque ne sont jamais effacées"));
echo $row($t('Alertes envoyées gardées (mois)'), $txt('retention_alerts_months', 'number'), $hint("seulement quand la vulnérabilité n'est plus active sur l'actif"));
echo $row($t('Bulletins de veille traités gardés (mois)'), $txt('retention_bulletins_months', 'number'));
echo $row($t('Journal des décisions gardé (mois)'), $txt('retention_logs_months', 'number'));
echo $row($t('Rendre la place disque (reconstruction des tables)'), $box('maintenance_optimize'), $hint('seulement si au moins 50 Mo et 20 % de la table sont libres ; la table est bloquée en écriture pendant la reconstruction'));
echo '</table>';
$sizes = \GlpiPlugin\Vulnwatch\Maintenance::sizes();
$tot = array_sum(array_map(static fn($x) => $x['data_mb'] + $x['index_mb'], $sizes));
$free = array_sum(array_column($sizes, 'free_mb'));
echo "<details class='mb-3'><summary>" . Ui::e(sprintf(__('Taille actuelle : %1$s Mo, dont %2$s Mo récupérables', 'vulnwatch'), number_format($tot, 0, ',', ' '), number_format($free, 0, ',', ' ')))
    . (Config::get('maintenance_last_run') !== '' ? ' — ' . Ui::e(sprintf(__('dernier entretien : %s', 'vulnwatch'), Html::convDateTime(Config::get('maintenance_last_run')))) : '') . '</summary>';
echo "<table class='table table-sm w-auto small'><thead><tr><th>" . $t('Table') . '</th><th>' . $t('Lignes (environ)') . '</th><th>' . $t('Données (Mo)') . '</th><th>' . $t('Index (Mo)') . '</th><th>' . $t('Libre (Mo)') . '</th></tr></thead><tbody>';
foreach ($sizes as $sz) {
    if ($sz['data_mb'] + $sz['index_mb'] + $sz['free_mb'] < 0.5) {
        continue;
    }
    echo '<tr><td>' . Ui::e(substr($sz['table'], strlen(\GlpiPlugin\Vulnwatch\Maintenance::TABLES_PREFIX))) . '</td><td>' . number_format($sz['rows'], 0, ',', ' ') . '</td><td>' . $sz['data_mb'] . '</td><td>' . $sz['index_mb'] . '</td><td>' . $sz['free_mb'] . '</td></tr>';
}
echo '</tbody></table></details>';
echo '<h3>' . $t('Alertes') . "</h3><p class='small'>"
    . $t("Nouvelle P1, entrée d'une CVE du parc au catalogue KEV, régression et acceptation de risque échue sont envoyées par les notifications GLPI (courriel et/ou notification dans GLPI), regroupées par entité à chaque analyse.")
    . " <a href='" . Ui::e(Notification::getSearchURL()) . "'>" . $t('notifications GLPI') . '</a>. '
    . $t("Destinataires par défaut : administrateur GLPI, administrateur de l'entité et profils qui configurent VulnWatch ; modèle « VulnWatch – alertes ». Aucun ticket n'est créé.") . ' '
    . $t('Les notifications GLPI doivent être activées (Configuration > Notifications).') . '</p>';
if ($canEdit) {
    echo Html::submit(_sx('button', 'Save'), ['name' => 'save_config', 'class' => 'btn btn-primary']) . ' ';
    echo Html::submit(__('Lancer la collecte maintenant', 'vulnwatch'), ['name' => 'run_collect', 'class' => 'btn btn-outline-secondary']) . ' ';
    echo Html::submit(__('Lancer l\'analyse maintenant', 'vulnwatch'), ['name' => 'run_analyze', 'class' => 'btn btn-outline-secondary']) . ' ';
    echo Html::submit(__('Lancer l\'entretien maintenant', 'vulnwatch'), ['name' => 'run_maintenance', 'class' => 'btn btn-outline-secondary']);
}
Html::closeForm();

echo "<h3 class='mt-4'>" . $t("Données transmises à l'extérieur") . "</h3><p class='small'>" . $t("Le rapprochement est entièrement local : aucun nom de logiciel, version, machine ou entité n'est transmis.") . "</p><ul class='small'>";
foreach (Cron::connectors() as $c) {
    echo '<li><strong>' . Ui::e($c->getLabel()) . '</strong> (' . ($c->isEnabled() ? $t('activé') : $t('désactivé')) . ') : ' . Ui::e($c->describeOutboundData()) . '</li>';
}
echo '</ul>';

echo "<h3 class='mt-4'>" . __('Journal des décisions', 'vulnwatch') . "</h3><table class='table table-sm small'><thead><tr><th>" . __('Date', 'vulnwatch') . "</th><th>" . __('Utilisateur', 'vulnwatch') . "</th><th>" . __('Action', 'vulnwatch') . "</th><th>" . __('Objet', 'vulnwatch') . "</th><th>" . __('Détails', 'vulnwatch') . "</th></tr></thead><tbody>";
foreach ($DB->request(['FROM' => 'glpi_plugin_vulnwatch_decisionlogs', 'WHERE' => [Ui::entityCriteria('glpi_plugin_vulnwatch_decisionlogs')], 'ORDER' => 'id DESC', 'LIMIT' => 100]) as $l) {
    echo '<tr><td>' . Ui::e($l['date_creation']) . '</td><td>' . Ui::e($l['users_id'] ? getUserName((int) $l['users_id']) : 'automatique') . '</td><td>' . Ui::e($l['action']) . '</td><td>' . Ui::e($l['object_type'] . ' #' . $l['object_id']) . '</td><td><code>' . Ui::e($l['details']) . '</code></td></tr>';
}
echo '</tbody></table></div>';
Html::footer();
