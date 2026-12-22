<?php

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Cron;
use GlpiPlugin\Vulnwatch\Logger;
use GlpiPlugin\Vulnwatch\Matching\Analyzer;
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
        foreach (['nvd_enabled', 'kev_enabled', 'kev_track_all', 'eol_enabled', 'nvd_product_scan', 'epss_enabled', 'cve5_enabled', 'distro_enabled', 'msrc_enabled', 'verify_enabled', 'attest_require_validation'] as $b) {
            $in[$b] = !empty($_POST[$b]) ? '1' : '0';
        }
        foreach (Config::SECRETS as $secret) {
            if (($in[$secret] ?? '') === '********') {
                unset($in[$secret]); // inchangé
            }
        }
        $in['nvd_mode'] = in_array($in['nvd_mode'] ?? '', ['referenced', 'incremental'], true) ? $in['nvd_mode'] : 'referenced';
        $in['stale_days'] = (string) max(1, min(365, (int) ($in['stale_days'] ?? 30)));
        $in['nvd_product_source'] = ($in['nvd_product_source'] ?? '') === 'inventory' ? 'inventory' : 'dictionary';
        $in['nvd_product_refresh_days'] = (string) max(1, min(90, (int) ($in['nvd_product_refresh_days'] ?? 7)));
        $in['verify_timeout'] = (string) max(5, min(1440, (int) ($in['verify_timeout'] ?? 120)));
        $in['attest_max_days'] = (string) max(1, min(365, (int) ($in['attest_max_days'] ?? 90)));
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
    } elseif (isset($_POST['run_collect'])) {
        Cron::cronVulnwatchCollect();
        Session::addMessageAfterRedirect(__('Collecte exécutée (voir le journal vulnwatch.log).', 'vulnwatch'));
    } elseif (isset($_POST['run_analyze'])) {
        $s = (new Analyzer())->run();
        $s['alerts'] = \GlpiPlugin\Vulnwatch\Alert::detect();
        $s['notified'] = \GlpiPlugin\Vulnwatch\Alert::notifyPending();
        Session::addMessageAfterRedirect(htmlescape('Analyse : ' . json_encode($s)));
    }
    Html::back();
}

Ui::header(__('Configuration VulnWatch', 'vulnwatch'), 'config');
$canEdit = Session::haveRight('plugin_vulnwatch_config', UPDATE);
$v = static fn($k) => Ui::e(Config::get($k));
$chk = static fn($k) => Config::getBool($k) ? ' checked' : '';
echo "<div class='container-fluid'><form method='post' action='" . Ui::e(Menu::url('config.php')) . "'>";
echo "<h3>Sources</h3><table class='table table-sm w-auto'>";
echo "<tr><td>NVD activée</td><td><input type='checkbox' class='form-check-input' name='nvd_enabled' value='1'{$chk('nvd_enabled')}></td></tr>";
echo "<tr><td>Clé d'API NVD (facultative, augmente le débit)</td><td><input class='form-control' name='nvd_api_key' value='" . (Config::get('nvd_api_key') !== '' ? '********' : '') . "' autocomplete='off'></td></tr>";
echo "<tr><td>Mode NVD</td><td><select class='form-select' name='nvd_mode'><option value='referenced'" . (Config::get('nvd_mode') === 'referenced' ? ' selected' : '') . ">CVE citées par les flux ou ajoutées (par identifiant)</option><option value='incremental'" . (Config::get('nvd_mode') === 'incremental' ? ' selected' : '') . ">Toutes les CVE modifiées (par dates)</option></select></td></tr>";
echo "<tr><td>URL de l'API NVD (miroir interne possible)</td><td><input class='form-control' name='nvd_url' value='{$v('nvd_url')}'></td></tr>";
echo "<tr><td>Lot NVD par exécution</td><td><input class='form-control' type='number' name='nvd_batch_size' value='{$v('nvd_batch_size')}'></td></tr>";
echo "<tr><td>CISA KEV activé</td><td><input type='checkbox' class='form-check-input' name='kev_enabled' value='1'{$chk('kev_enabled')}> <span class='small'>dernière synchro : {$v('kev_last_sync')} {$v('kev_last_error')}</span></td></tr>";
echo "<tr><td>Suivre toutes les CVE KEV (pas seulement celles déjà connues)</td><td><input type='checkbox' class='form-check-input' name='kev_track_all' value='1'{$chk('kev_track_all')}></td></tr>";
echo "<tr><td><strong>Fins de vie (endoflife.date)</strong><br><span class='small text-muted'>Signale les systèmes et logiciels qui ne reçoivent plus de correctifs (Windows 10, Java 8, PHP 7.4…). Liste figée de " . count(\GlpiPlugin\Vulnwatch\Eol::slugs()) . " produits, la même pour tous : rien ne sort du parc.</span></td><td><input type='checkbox' class='form-check-input' name='eol_enabled' value='1'{$chk('eol_enabled')}></td></tr>";
$nDict = count(\GlpiPlugin\Vulnwatch\Matching\Dictionary::cpes());
$srcSel = static fn(string $k) => Config::get('nvd_product_source') === $k || ($k === 'dictionary' && Config::get('nvd_product_source') !== 'inventory') ? ' checked' : '';
echo "<tr><td><strong>Toutes les CVE des produits suivis</strong><br><span class='small text-muted'>Part des produits plutôt que de l'actualité : une vieille faille que personne ne cite remonte quand même. Une clé d'API NVD est vivement conseillée.</span></td><td><input type='checkbox' class='form-check-input' name='nvd_product_scan' value='1'{$chk('nvd_product_scan')}></td></tr>";
echo "<tr><td>Produits interrogés</td><td>"
    . "<label class='d-block'><input type='radio' class='form-check-input me-1' name='nvd_product_source' value='dictionary'{$srcSel('dictionary')}> <strong>Dictionnaire du plugin</strong> (" . (int) $nDict . " produits, liste figée, la même pour tous) — <span class='text-success'>ne révèle rien de votre parc</span>, mais ne couvre que ces produits</label>"
    . "<label class='d-block'><input type='radio' class='form-check-input me-1' name='nvd_product_source' value='inventory'{$srcSel('inventory')}> <strong>Produits reconnus dans le parc</strong> (" . count(\GlpiPlugin\Vulnwatch\Source\NvdProductConnector::productsFromInventory()) . " aujourd'hui) — couvre tout ce qui est reconnu, mais <span class='text-danger'>la NVD reçoit la liste de ces produits</span> (sans version, machine ni entité)</label></td></tr>";
echo "<tr><td>Rafraîchissement par produit (jours)</td><td><input class='form-control' type='number' name='nvd_product_refresh_days' value='{$v('nvd_product_refresh_days')}'></td></tr>";
echo "<tr><td>URL du catalogue KEV</td><td><input class='form-control' name='kev_url' value='{$v('kev_url')}'></td></tr>";
echo "<tr><td>EPSS (FIRST) : probabilité d'exploitation</td><td><input type='checkbox' class='form-check-input' name='epss_enabled' value='1'{$chk('epss_enabled')}> <span class='small text-danger'>{$v('epss_last_error')}</span></td></tr>";
echo "<tr><td>URL de l'API EPSS</td><td><input class='form-control' name='epss_url' value='{$v('epss_url')}'></td></tr>";
echo "<tr><td>CVE.org (éditeur/CNA et CISA Vulnrichment) quand la NVD n'a pas encore analysé</td><td><input type='checkbox' class='form-check-input' name='cve5_enabled' value='1'{$chk('cve5_enabled')}></td></tr>";
echo "<tr><td>URL de l'API CVE Services</td><td><input class='form-control' name='cve5_url' value='{$v('cve5_url')}'></td></tr>";
echo "<tr><td>Avis des distributions Linux (Debian, Ubuntu, Red Hat et dérivées)<br><span class='small text-muted'>interrogés seulement pour les distributions présentes dans l'inventaire</span></td><td><input type='checkbox' class='form-check-input' name='distro_enabled' value='1'{$chk('distro_enabled')}></td></tr>";
echo "<tr><td>URL de l'API OSV (Debian, Ubuntu)</td><td><input class='form-control' name='osv_url' value='{$v('osv_url')}'></td></tr>";
echo "<tr><td>URL de l'API Red Hat Security Data</td><td><input class='form-control' name='redhat_url' value='{$v('redhat_url')}'></td></tr>";
echo "<tr><td>Bulletins Microsoft : correctifs de Windows (build corrigé, KB)<br><span class='small text-muted'>interrogés seulement pour les CVE Windows et si des postes Windows sont inventoriés</span></td><td><input type='checkbox' class='form-check-input' name='msrc_enabled' value='1'{$chk('msrc_enabled')}></td></tr>";
echo "<tr><td>URL des avis CSAF Microsoft</td><td><input class='form-control' name='msrc_url' value='{$v('msrc_url')}'></td></tr>";
echo "</table><h3>Analyse</h3><table class='table table-sm w-auto'>";
echo "<tr><td>Inventaire considéré comme ancien après (jours)</td><td><input class='form-control' type='number' name='stale_days' value='{$v('stale_days')}'></td></tr>";
echo "</table><h3>Vérification des campagnes</h3><p class='small'>Quand un ticket de campagne passe en « Résolu », VulnWatch demande un inventaire immédiat aux agents des postes concernés "
    . "(comme le bouton « Forcer l'inventaire » de GLPI), relance l'analyse, puis clôt le ticket si tout est corrigé ou le remet en cours avec la liste de ce qui reste. "
    . "Côté agent : serveur HTTP actif (port 62354 par défaut), joignable depuis le serveur GLPI, et adresse du serveur GLPI dans <code>httpd-trust</code>. "
    . "Nécessite l'action automatique <code>vulnwatchVerify</code> (toutes les 2 minutes).</p><table class='table table-sm w-auto'>";
echo "<tr><td>Vérifier les tickets de campagne au passage en « Résolu »</td><td><input type='checkbox' class='form-check-input' name='verify_enabled' value='1'{$chk('verify_enabled')}></td></tr>";
echo "<tr><td>Ports d'agent autorisés<br><span class='small text-muted'>l'adresse et le port d'un agent viennent du poste lui-même : VulnWatch n'appelle que ces ports</span></td><td><input class='form-control' name='verify_agent_ports' value='{$v('verify_agent_ports')}'></td></tr>";
echo "<tr><td>Réseaux des postes (CIDR, un par ligne)<br><span class='small text-muted'>VulnWatch n'appelle un agent que si son IP est dans ces réseaux ; jamais de lien local ni de proxy</span></td><td><textarea class='form-control' name='verify_agent_networks' rows='3'>{$v('verify_agent_networks')}</textarea></td></tr>";
echo "<tr><td>Correction déclarée : validation par une seconde personne</td><td><input type='checkbox' class='form-check-input' name='attest_require_validation' value='1'{$chk('attest_require_validation')}></td></tr>";
echo "<tr><td>Correction déclarée : durée maximale (jours)</td><td><input class='form-control' type='number' name='attest_max_days' value='{$v('attest_max_days')}'></td></tr>";
echo "<tr><td>Attente maximale des inventaires (minutes)<br><span class='small text-muted'>passé ce délai, les postes sans nouvel inventaire comptent comme non vérifiés</span></td><td><input class='form-control' type='number' name='verify_timeout' value='{$v('verify_timeout')}'></td></tr>";
echo "</table><h3>Sécurité des récupérations</h3><table class='table table-sm w-auto'>";
echo "<tr><td>Délai maximal (s)</td><td><input class='form-control' type='number' name='http_timeout' value='{$v('http_timeout')}'></td></tr>";
echo "<tr><td>Taille maximale (octets)</td><td><input class='form-control' type='number' name='http_max_bytes' value='{$v('http_max_bytes')}'></td></tr>";
echo "<tr><td>Ports autorisés</td><td><input class='form-control' name='http_allowed_ports' value='{$v('http_allowed_ports')}'></td></tr>";
echo "<tr><td>Sources internes explicitement autorisées<br><span class='small text-muted'>un nom d'hôte, une IP ou un CIDR par ligne ; tout le reste du réseau interne est refusé (SSRF)</span></td><td><textarea class='form-control' name='http_internal_allowlist' rows='3'>{$v('http_internal_allowlist')}</textarea></td></tr>";
echo "<tr><td>Proxy sortant (facultatif)<br><span class='small text-muted'>chiffré en base ; avec un proxy, c'est lui qui résout les noms : la protection contre le DNS rebinding ne s'applique plus</span></td><td><input class='form-control' name='http_proxy' value='" . (Config::get('http_proxy') !== '' ? '********' : '') . "' placeholder='http://proxy:3128' autocomplete='off'></td></tr>";
echo '</table>';
echo "<h3>Alertes</h3><p class='small'>Nouvelle P1, entrée d'une CVE du parc au catalogue KEV, régression et acceptation de risque échue sont envoyées par les "
    . "<a href='" . Ui::e(Notification::getSearchURL()) . "'>notifications GLPI</a> (courriel et/ou notification dans GLPI), regroupées par entité à chaque analyse. "
    . "Destinataires par défaut : administrateur GLPI, administrateur de l'entité et profils qui configurent VulnWatch ; modèle « VulnWatch – alertes ». Aucun ticket n'est créé. "
    . "Les notifications GLPI doivent être activées (Configuration > Notifications).</p>";
if ($canEdit) {
    echo Html::submit(_sx('button', 'Save'), ['name' => 'save_config', 'class' => 'btn btn-primary']) . ' ';
    echo Html::submit(__('Lancer la collecte maintenant', 'vulnwatch'), ['name' => 'run_collect', 'class' => 'btn btn-outline-secondary']) . ' ';
    echo Html::submit(__('Lancer l\'analyse maintenant', 'vulnwatch'), ['name' => 'run_analyze', 'class' => 'btn btn-outline-secondary']);
}
Html::closeForm();

echo "<h3 class='mt-4'>Données transmises à l'extérieur</h3><p class='small'>Le rapprochement est entièrement local : aucun nom de logiciel, version, machine ou entité n'est transmis.</p><ul class='small'>";
foreach (Cron::connectors() as $c) {
    echo '<li><strong>' . Ui::e($c->getLabel()) . '</strong> (' . ($c->isEnabled() ? 'activé' : 'désactivé') . ') : ' . Ui::e($c->describeOutboundData()) . '</li>';
}
echo '</ul>';

echo "<h3 class='mt-4'>Journal des décisions</h3><table class='table table-sm small'><thead><tr><th>Date</th><th>Utilisateur</th><th>Action</th><th>Objet</th><th>Détails</th></tr></thead><tbody>";
foreach ($DB->request(['FROM' => 'glpi_plugin_vulnwatch_decisionlogs', 'WHERE' => [Ui::entityCriteria('glpi_plugin_vulnwatch_decisionlogs')], 'ORDER' => 'id DESC', 'LIMIT' => 100]) as $l) {
    echo '<tr><td>' . Ui::e($l['date_creation']) . '</td><td>' . Ui::e($l['users_id'] ? getUserName((int) $l['users_id']) : 'automatique') . '</td><td>' . Ui::e($l['action']) . '</td><td>' . Ui::e($l['object_type'] . ' #' . $l['object_id']) . '</td><td><code>' . Ui::e($l['details']) . '</code></td></tr>';
}
echo '</tbody></table></div>';
Html::footer();
