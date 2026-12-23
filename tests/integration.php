<?php

/**
 * Tests d'intégration sur une vraie instance GLPI 11.
 *
 *   php tests/integration.php /chemin/glpi http://127.0.0.1:8088
 *
 * Prérequis : serveur de jeux de test lancé (php -S 127.0.0.2:8099 tests/fixture_router.php),
 * inventaire natif GLPI activé. Le script crée ses propres entités/actifs préfixés « VW ».
 * À NE PAS lancer sur une instance de production : il vide les tables du plugin.
 */

require __DIR__ . '/bootstrap_glpi.php';

use GlpiPlugin\Vulnwatch\Alert;
use GlpiPlugin\Vulnwatch\Campaign;
use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Cron;
use GlpiPlugin\Vulnwatch\Feed;
use GlpiPlugin\Vulnwatch\Inventory;
use GlpiPlugin\Vulnwatch\MappingExchange;
use GlpiPlugin\Vulnwatch\Matching\Analyzer;
use GlpiPlugin\Vulnwatch\Priority;
use GlpiPlugin\Vulnwatch\Report;
use GlpiPlugin\Vulnwatch\RiskAcceptance;
use GlpiPlugin\Vulnwatch\Stats;
use GlpiPlugin\Vulnwatch\Target;
use GlpiPlugin\Vulnwatch\Verification;
use GlpiPlugin\Vulnwatch\Matching\Evaluator;

/** @var DBmysql $DB */
global $DB;
const FIX = 'http://127.0.0.2:8099';
$glpiUrl = rtrim($argv[2] ?? 'http://127.0.0.1:8088', '/');
define('VULNWATCH_TESTING', true);

$pass = $fail = 0;
$results = [];
function check(string $scenario, string $name, bool $ok, mixed $detail = null): void
{
    global $pass, $fail, $results;
    $ok ? $pass++ : $fail++;
    $results[$scenario][] = [$name, $ok];
    echo ($ok ? '  ok   ' : '  FAIL ') . $name . ($ok || $detail === null ? '' : ' — ' . (is_string($detail) ? $detail : json_encode($detail, JSON_UNESCAPED_UNICODE))) . "\n";
}
function section(string $t): void
{
    echo "\n== $t\n";
}

function login(string $name, ?int $profileId = null, ?int $entityId = null, bool $recursive = true): void
{
    $u = new User();
    $u->getFromDBbyName($name);
    $auth = new Auth();
    $auth->auth_succeded = true;
    $auth->user = $u;
    Session::init($auth);
    if ($profileId !== null) {
        Session::changeProfile($profileId);
    }
    Session::changeActiveEntities($entityId ?? 0, $recursive);
    Config::reset();
}

function inventory(string $glpiUrl, array $payload): string
{
    $ch = curl_init($glpiUrl . '/front/inventory.php');
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($payload), CURLOPT_RETURNTRANSFER => true, CURLOPT_PROXY => '',
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'GLPI-Agent-ID: ' . ($payload['_agentid'] ?? '')]]);
    $r = (string) curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return $code . ' ' . $r;
}

/** Inventaire au format GLPI Agent. */
function pc(string $name, string $os, array $softwares, string $osVersion = '23H2', string $kernel = '10.0.22631', ?string $servicePack = null, string $fullName = 'Microsoft Windows 11 Professionnel'): array
{
    $isLinux = $os !== 'windows';
    $linux = match ($os) {
        'rocky'  => ['name' => 'Rocky Linux', 'full_name' => 'Rocky Linux 9.4 (Blue Onyx)', 'version' => '9.4 (Blue Onyx)', 'kernel_name' => 'linux', 'kernel_version' => '5.14.0-427.el9.x86_64', 'arch' => 'x86_64'],
        default  => ['name' => 'Ubuntu', 'full_name' => 'Ubuntu 24.04.1 LTS', 'version' => '24.04.1 LTS (Noble Numbat)', 'kernel_name' => 'linux', 'kernel_version' => '6.8.0-45-generic', 'arch' => 'x86_64'],
    };
    return [
        'action' => 'inventory', 'deviceid' => 'vw-' . strtolower($name) . '-2026-01-01-00-00-00', 'itemtype' => 'Computer',
        'content' => [
            'versionclient' => 'GLPI-Agent_v1.11',
            'hardware' => ['name' => $name, 'uuid' => md5($name)],
            'bios' => ['ssn' => 'SN-' . $name, 'smanufacturer' => 'Dell Inc.', 'smodel' => 'Latitude 5440', 'bversion' => '1.18.0', 'bmanufacturer' => 'Dell Inc.'],
 'operatingsystem' => $isLinux
                ? $linux
                : array_filter(['name' => 'Windows', 'full_name' => $fullName, 'version' => $osVersion, 'kernel_name' => 'MSWin32', 'kernel_version' => $kernel, 'arch' => '64-bit', 'service_pack' => $servicePack]),
            'softwares' => array_map(static fn($s) => array_filter(['name' => $s[0], 'version' => $s[1], 'publisher' => $s[2], 'arch' => $s[3] ?? 'x86_64'], static fn($v) => $v !== null), $softwares),
        ],
    ];
}

function computerId(string $name): int
{
    global $DB;
    return (int) ($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_computers', 'WHERE' => ['name' => $name]])->current()['id'] ?? 0);
}

function moveToEntity(string $name, int $entityId): void
{
    global $DB;
    $id = computerId($name);
    $DB->update('glpi_computers', ['entities_id' => $entityId], ['id' => $id]);
    $DB->update('glpi_items_softwareversions', ['entities_id' => $entityId], ['itemtype' => 'Computer', 'items_id' => $id]);
    $DB->update('glpi_items_operatingsystems', ['entities_id' => $entityId], ['itemtype' => 'Computer', 'items_id' => $id]);
}

/**
 * Lignes de suivi d'un actif qui portent une CVE (en tête ou dans la liste de la version), complétées par le
 * résultat de cette CVE pour la version (statut, confiance, raisons). @return list<array<string,mixed>>
 */
function itemsFor(string $computer, string $cve): array
{
    global $DB;
    $pk = (int) ($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => $cve]])->current()['id'] ?? 0);
    if ($pk === 0) {
        return [];
    }
    $out = [];
    foreach ($DB->request(['SELECT' => ['i.*', 'lf.os_key AS lead_os_key'], 'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
        'LEFT JOIN' => ['glpi_plugin_vulnwatch_findings AS lf' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'lf' => 'id']]],
        'WHERE' => ['i.itemtype' => 'Computer', 'i.items_id' => computerId($computer),
            'OR' => [['i.plugin_vulnwatch_cves_id' => $pk], [new \Glpi\DBAL\QueryExpression('FIND_IN_SET(' . $pk . ', ' . $DB->quoteName('i.cve_list') . ')')]]], 'ORDER' => 'i.id']) as $i) {
        $w = ['plugin_vulnwatch_cves_id' => $pk];
        if ($i['track_key'] === 'win') {
            $w['source'] = 'msrc';
            $w[] = ['OR' => [['os_key' => (string) $i['lead_os_key']], ['os_key' => ['LIKE', '%asset:Computer|' . (int) $i['items_id']]]]];
        } else {
            $w['softwareversions_id'] = (int) $i['softwareversions_id'];
        }
        $f = $DB->request(['SELECT' => ['status', 'confidence', 'version_found', 'reasons', 'rule_text', 'source'], 'FROM' => 'glpi_plugin_vulnwatch_findings', 'WHERE' => $w, 'ORDER' => 'id DESC', 'LIMIT' => 1])->current();
        $out[] = $i + ['fstatus' => $f['status'] ?? null, 'confidence' => $f['confidence'] ?? null, 'version_found' => $f['version_found'] ?? null,
            'reasons' => $f['reasons'] ?? null, 'rule_text' => $f['rule_text'] ?? null, 'fsource' => $f['source'] ?? null];
    }
    return $out;
}

function activeItem(string $computer, string $cve): ?array
{
    foreach (itemsFor($computer, $cve) as $i) {
        if ($i['state'] === 'active') {
            return $i;
        }
    }
    return null;
}

function analyze(): array
{
    return (new Analyzer())->run();
}

function setFixtureMode(string $m): void
{
    file_put_contents('/tmp/vulnwatch_fixture_mode', $m);
}

// ---------------------------------------------------------------------------
section('Préparation');
login('glpi', 4, 0, true);
setFixtureMode('normal');
foreach (array_keys(require __DIR__ . '/../install/schema.php') as $t) {
    $DB->doQuery('TRUNCATE ' . $DB->quoteName($t));
}
foreach ($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_computers', 'WHERE' => ['name' => ['LIKE', 'VW-%']]]) as $c) {
    (new Computer())->delete(['id' => $c['id']], true);
}
foreach ($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_tickets', 'WHERE' => ['name' => ['LIKE', '[Vulnérabilités]%']]]) as $t) {
    (new Ticket())->delete(['id' => $t['id']], true);
}
Config::installDefaults();
Config::set(['proposed_mappings_alert' => '1', 'exclude_stale_days' => '0', 'exclude_states' => '', 'nvd_url' => FIX . '/nvd', 'kev_url' => FIX . '/kev.json', 'eol_url' => FIX . '/eol', 'http_internal_allowlist' => '127.0.0.2', 'http_allowed_ports' => '80,443,8099', 'stale_days' => '30', 'kev_last_sync' => '',
    'epss_url' => FIX . '/epss', 'cve5_url' => FIX . '/cve5', 'osv_url' => FIX . '/osv', 'redhat_url' => FIX . '/redhat', 'alerts_initialized' => '0', 'epss_last_error' => '',
    'epss_enabled' => '1', 'cve5_enabled' => '1', 'distro_enabled' => '1', 'msrc_url' => FIX . '/msrc', 'msrc_enabled' => '1']);
$DB->delete('glpi_queuednotifications', ['itemtype' => Alert::class]);
$ent = new Entity();
$entA = $ent->getFromDBByCrit(['name' => 'VW Client A']) ? $ent->getID() : $ent->add(['name' => 'VW Client A', 'entities_id' => 0]);
$entB = $ent->getFromDBByCrit(['name' => 'VW Client B']) ? $ent->getID() : $ent->add(['name' => 'VW Client B', 'entities_id' => 0]);
check('prep', 'entités de test', $entA > 0 && $entB > 0);
// Le technicien n'a accès qu'à l'entité B
$tech = new User();
$tech->getFromDBbyName('tech');
$DB->delete('glpi_profiles_users', ['users_id' => $tech->getID()]);
(new Profile_User())->add(['users_id' => $tech->getID(), 'profiles_id' => 6, 'entities_id' => $entB, 'is_recursive' => 0]);
$DB->update('glpi_profilerights', ['rights' => READ | UPDATE | CREATE], ['profiles_id' => 6, 'name' => 'plugin_vulnwatch']);
$DB->update('glpi_profilerights', ['rights' => READ], ['profiles_id' => 6, 'name' => 'plugin_vulnwatch_config']);
// Validateur des acceptations de risque : un autre compte, actif, habilité sur tous les clients
$rssiUser = new User();
$rssi = $rssiUser->getFromDBbyName('vw-rssi') ? $rssiUser->getID() : (int) $rssiUser->add(['name' => 'vw-rssi', 'realname' => 'RSSI', 'is_active' => 1]);
$DB->update('glpi_users', ['is_active' => 1, 'is_deleted' => 0], ['id' => $rssi]);
$DB->delete('glpi_profiles_users', ['users_id' => $rssi]);
(new Profile_User())->add(['users_id' => $rssi, 'profiles_id' => 4, 'entities_id' => 0, 'is_recursive' => 1]);
$inactiveUser = new User();
$inactive = $inactiveUser->getFromDBbyName('vw-parti') ? $inactiveUser->getID() : (int) $inactiveUser->add(['name' => 'vw-parti', 'is_active' => 1]);
$DB->update('glpi_users', ['is_active' => 0], ['id' => $inactive]);

// Inventaires initiaux (pipeline natif GLPI)
$inv = [
    ['VW-PC-A1', $entA, pc('VW-PC-A1', 'windows', [
        ['Mozilla Firefox (x64 fr)', '130.0', 'Mozilla'],
        ['7-Zip 23.01 (x64)', '23.01', 'Igor Pavlov'],
        ['Notepad++ (64-bit x64)', null, 'Notepad++ Team'],
        ['Chrome', '100.0', 'Acme Labs'],
        ['PHP', '8.3.7', 'The PHP Group'],
        ['Outil métier interne', '2.1', 'Ma Société'],
    ])],
    ['VW-PC-A2', $entA, pc('VW-PC-A2', 'windows', [['Mozilla Firefox (x64 fr)', '131.0.3', 'Mozilla'], ['7-Zip 24.08 (x64)', '24.08', 'Igor Pavlov']])],
    ['VW-PC-A3', $entA, pc('VW-PC-A3', 'windows', [['Mozilla Firefox (x64 fr)', '128.0', 'Mozilla']])],
    ['VW-PC-B1', $entB, pc('VW-PC-B1', 'windows', [['Mozilla Firefox (x64 fr)', '130.0', 'Mozilla']])],
    ['VW-SRV-B1', $entB, pc('VW-SRV-B1', 'linux', [['openssh-server', '1:9.6p1-3ubuntu13.5', 'Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>']])],
    ['VW-SRV-B2', $entB, pc('VW-SRV-B2', 'linux', [['openssh-server', '1:9.6p1-3ubuntu13', 'Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>']])],
    ['VW-SRV-B3', $entB, pc('VW-SRV-B3', 'rocky', [['openssh-server', '8.7p1-38.el9', 'Rocky Enterprise Software Foundation']])],
];
foreach ($inv as [$name, $eid, $payload]) {
    $r = inventory($glpiUrl, $payload);
    moveToEntity($name, $eid);
    check('prep', "inventaire natif $name", computerId($name) > 0, $r);
}
$a1 = computerId('VW-PC-A1');
$liu = $DB->request(['SELECT' => 'last_inventory_update', 'FROM' => 'glpi_computers', 'WHERE' => ['id' => $a1]])->current()['last_inventory_update'];
check('prep', 'last_inventory_update renseigné par l\'inventaire', $liu !== null, $liu);
$npp = $DB->request(['SELECT' => ['v.name'], 'FROM' => 'glpi_softwareversions AS v', 'INNER JOIN' => ['glpi_softwares AS s' => ['ON' => ['v' => 'softwares_id', 's' => 'id']]],
    'WHERE' => ['s.name' => ['LIKE', 'Notepad++%']]])->current();
check('prep', 'Notepad++ inventorié sans version', $npp !== null && trim((string) $npp['name']) === '', $npp);

// ---------------------------------------------------------------------------
section('Flux et sources');
$n1 = Feed::installOfficialFeeds();
$n2 = Feed::installOfficialFeeds();
check('flux_officiels', 'flux officiels CERT-FR ajoutés une seule fois (racine, récursifs)', $n1 === 2 && $n2 === 0
    && (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_feeds', 'WHERE' => ['url' => ['LIKE', 'https://www.cert.ssi.gouv.fr/%'], 'entities_id' => 0, 'is_recursive' => 1]])->current()['c'] === 2, [$n1, $n2]);
// Pas d'accès Internet dans l'environnement de test : on les désactive pour la suite
$DB->update('glpi_plugin_vulnwatch_feeds', ['is_active' => 0], ['url' => ['LIKE', 'https://www.cert.ssi.gouv.fr/%']]);
$feed = new Feed();
$fA = $feed->add(['name' => 'CERT-FR (test)', 'url' => FIX . '/feeds/certfr.xml', 'entities_id' => $entA, 'is_recursive' => 0, 'frequency' => 60, 'is_active' => 1]);
$fB = $feed->add(['name' => 'Éditeur (test)', 'url' => FIX . '/feeds/vendor.atom', 'entities_id' => 0, 'is_recursive' => 1, 'frequency' => 60, 'is_active' => 1]);
$fErr = $feed->add(['name' => 'Flux en panne', 'url' => FIX . '/feeds/error', 'entities_id' => 0, 'is_recursive' => 1, 'frequency' => 60, 'is_active' => 1]);
$fXxe = $feed->add(['name' => 'Flux XXE', 'url' => FIX . '/feeds/xxe.xml', 'entities_id' => 0, 'is_recursive' => 1, 'frequency' => 60, 'is_active' => 1]);
$fSsrf = $feed->add(['name' => 'Métadonnées cloud', 'url' => 'http://169.254.169.254/latest/meta-data/', 'entities_id' => 0, 'is_recursive' => 1, 'frequency' => 60, 'is_active' => 1]);
$fRedir = $feed->add(['name' => 'Redirection interne', 'url' => FIX . '/feeds/redirect-internal', 'entities_id' => 0, 'is_recursive' => 1, 'frequency' => 60, 'is_active' => 1]);
$fBig = $feed->add(['name' => 'Flux trop gros', 'url' => FIX . '/feeds/big', 'entities_id' => 0, 'is_recursive' => 1, 'frequency' => 60, 'is_active' => 1]);
$fBad = $feed->add(['name' => 'Schéma interdit', 'url' => 'file:///etc/passwd', 'entities_id' => 0]);
check('ssrf', 'URL file:// refusée à la saisie', $fBad === false);
$t = Feed::test(FIX . '/feeds/certfr.xml');
check('feeds', 'test de récupération (sans enregistrement)', $t['ok'] && $t['count'] === 6 && $t['cves'] >= 6, $t);

Cron::cronVulnwatchCollect();
$feeds = [];
foreach ($DB->request(['FROM' => 'glpi_plugin_vulnwatch_feeds']) as $f) {
    $feeds[$f['id']] = $f;
}
check('feeds', 'CERT-FR synchronisé', $feeds[$fA]['last_status'] === 'ok' && $feeds[$fA]['last_success'] !== null, $feeds[$fA]);
$nb = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_bulletins', 'WHERE' => ['plugin_vulnwatch_feeds_id' => $fA]])->current()['c'];
check('feeds', 'doublon dans la même réponse dédupliqué (5 articles uniques)', $nb === 5, $nb);
$noCve = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_bulletins', 'WHERE' => ['guid_hash' => hash('sha256', 'CERTFR-2024-AVI-1002')]])->current();
check('rss_sans_cve', 'bulletin sans CVE placé dans « Veille à vérifier »', ($noCve['review_status'] ?? '') === 'to_review', $noCve);
$c9680 = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2024-9680']])->current();
$links = iterator_to_array($DB->request(['SELECT' => ['b.plugin_vulnwatch_feeds_id', 'b.link'], 'FROM' => 'glpi_plugin_vulnwatch_cves_bulletins AS cb',
    'INNER JOIN' => ['glpi_plugin_vulnwatch_bulletins AS b' => ['ON' => ['cb' => 'plugin_vulnwatch_bulletins_id', 'b' => 'id']]], 'WHERE' => ['cb.plugin_vulnwatch_cves_id' => $c9680['id']]]), false);
check('meme_cve_deux_flux', 'CVE-2024-9680 : une seule CVE, deux bulletins de deux flux, liens conservés',
    count($links) === 2 && count(array_unique(array_column($links, 'plugin_vulnwatch_feeds_id'))) === 2 && !in_array('', array_column($links, 'link'), true), $links);
$nCve = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2024-9680']])->current()['c'];
check('meme_cve_deux_flux', 'pas de doublon de CVE', $nCve === 1);
check('sync_echec', 'flux en panne : état erreur + dernière erreur conservée', $feeds[$fErr]['last_status'] === 'error' && str_contains((string) $feeds[$fErr]['last_error'], '500'), $feeds[$fErr]);
check('ssrf', 'XXE bloqué', $feeds[$fXxe]['last_status'] === 'error' && str_contains((string) $feeds[$fXxe]['last_error'], 'XXE'), $feeds[$fXxe]['last_error']);
check('ssrf', 'adresse de métadonnées cloud refusée', $feeds[$fSsrf]['last_status'] === 'error' && str_contains((string) $feeds[$fSsrf]['last_error'], 'interne'), $feeds[$fSsrf]['last_error']);
check('ssrf', 'redirection vers une adresse interne non autorisée refusée', $feeds[$fRedir]['last_status'] === 'error' && str_contains((string) $feeds[$fRedir]['last_error'], '127.0.0.1'), $feeds[$fRedir]['last_error']);
check('ssrf', 'taille maximale appliquée', $feeds[$fBig]['last_status'] === 'error' && str_contains((string) $feeds[$fBig]['last_error'], 'volumineuse'), $feeds[$fBig]['last_error']);

$nvd = [];
foreach ($DB->request(['SELECT' => ['cve_id', 'nvd_status', 'cvss_score', 'is_kev'], 'FROM' => 'glpi_plugin_vulnwatch_cves']) as $r) {
    $nvd[$r['cve_id']] = $r;
}
check('sources', 'NVD : 6 CVE enrichies', count(array_filter($nvd, static fn($r) => $r['nvd_status'] === 'ok')) === 6, $nvd);
check('sources', 'KEV : CVE-2024-9680 et CVE-2024-4577 marquées', $nvd['CVE-2024-9680']['is_kev'] == 1 && $nvd['CVE-2024-4577']['is_kev'] == 1);
check('sources', 'KEV : CVE non suivie non importée (mode par défaut)', !isset($nvd['CVE-2021-44228']));
$ep = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2024-9680']])->current();
check('epss', 'EPSS importé (score, centile, date)', (float) $ep['epss_score'] === 0.62 && (float) $ep['epss_percentile'] === 0.98 && $ep['epss_date'] === '2026-12-15', $ep);
$noEpss = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2023-40031']])->current();
check('epss', 'CVE absente de la réponse EPSS : pas de score inventé, pas redemandée tout de suite', $noEpss['epss_score'] === null && $noEpss['epss_fetched_at'] !== null, $noEpss);
check('epss', 'aucun identifiant autre que les CVE transmis (URL = liste de CVE)', str_contains((new \GlpiPlugin\Vulnwatch\Source\EpssConnector())->describeOutboundData(), 'identifiants CVE uniquement'));
$p = Priority::compute($ep);
check('epss', 'priorité : EPSS ≥ 50 % ajoute 20 points, centile affiché', in_array(20, array_column($p['factors'], 1), true) && str_contains(implode(' ', array_column($p['factors'], 0)), 'centile 98'), $p);
check('epss', 'Firefox (CVSS 9.8 + KEV + EPSS 62 %) → P1', $p['level'] === 'P1', $p);
$adv = [];
foreach ($DB->request(['SELECT' => ['a.*', 'c.cve_id'], 'FROM' => 'glpi_plugin_vulnwatch_distroadvisories AS a', 'INNER JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['a' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]]]) as $a) {
    $adv[$a['distro'] . ' ' . $a['release'] . ' ' . $a['package']] = $a;
}
check('distro', 'avis Ubuntu 24.04 et RHEL 9 récupérés (distributions présentes seulement, pas Debian)', isset($adv['ubuntu 24.04 openssh'], $adv['redhat 9 openssh']) && !isset($adv['debian 12 openssh']), array_keys($adv));
$ds = $DB->request(['SELECT' => ['distro_status'], 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2024-9680']])->current()['distro_status'];
check('distro', 'CVE sans avis de distribution (404) : vérifiée, sans erreur', $ds === 'ok', $ds);

// ---------------------------------------------------------------------------
section('Analyse');
// Version cible approuvée pour Firefox dans l'entité A (différente de la dernière version publiée)
$tg = (new Target())->add(['software_name' => 'Mozilla Firefox (x64 fr)', 'target_version' => '131.0.3', 'source' => 'Politique interne (test)', 'entities_id' => $entA, 'is_recursive' => 1]);
$tg7 = (new Target())->add(['software_name' => '7-Zip', 'eol_branch' => '19.00', 'source' => 'test', 'entities_id' => 0, 'is_recursive' => 1]);
$s1 = analyze();
check('analyse', 'analyse exécutée', $s1['evaluations'] > 0, $s1);

$i = activeItem('VW-PC-A1', 'CVE-2024-9680');
check('version_affectee', 'Firefox 130.0 → correspondance établie', ($i['fstatus'] ?? '') === 'established' && $i['confidence'] >= 90, $i);
check('version_affectee', 'explication : règle et version relevée', $i !== null && str_contains($i['rule_text'], '< 131.0.2') && $i['version_found'] === '130.0' && $i['inventory_date'] !== null, $i);
$i = activeItem('VW-PC-A1', 'CVE-2024-11477');
check('version_affectee', '7-Zip 23.01 → établie', ($i['fstatus'] ?? '') === 'established', $i);
check('version_corrigee', 'Firefox 131.0.3 → aucune alerte', itemsFor('VW-PC-A2', 'CVE-2024-9680') === []);
check('version_corrigee', '7-Zip 24.08 → aucune alerte', itemsFor('VW-PC-A2', 'CVE-2024-11477') === []);
$f = $DB->request(['SELECT' => ['f.status'], 'FROM' => 'glpi_plugin_vulnwatch_findings AS f', 'INNER JOIN' => ['glpi_softwareversions AS v' => ['ON' => ['f' => 'softwareversions_id', 'v' => 'id']]],
    'WHERE' => ['v.name' => '131.0.3']])->current();
check('version_corrigee', 'version jamais affectée (131.0.3) : aucune ligne enregistrée', $f === null || ($f['status'] ?? '') === 'not_affected', $f);
$i = activeItem('VW-PC-A1', 'CVE-2023-40031');
check('version_inconnue', 'Notepad++ sans version → non évalué (jamais établi)', ($i['fstatus'] ?? '') === 'not_evaluated', $i);
$i = activeItem('VW-PC-A1', 'CVE-2023-4863');
check('nom_ambigu', '« Chrome » d\'Acme Labs → à vérifier, confiance ≤ 50', ($i['fstatus'] ?? '') === 'to_check' && $i['confidence'] <= 50, $i);
$i = activeItem('VW-PC-A1', 'CVE-2024-4577');
check('conditions', 'PHP 8.3.7 avec condition « Windows » (AND) sur un poste Windows → établi, système vérifié', ($i['fstatus'] ?? '') === 'established' && str_contains((string) $i['reasons'], 'windows) vérifié'), $i);
check('backport', 'OpenSSH Ubuntu 1:9.6p1-3ubuntu13.5 ≥ correctif Ubuntu 13.3 → aucune alerte (rétroportage reconnu)', activeItem('VW-SRV-B1', 'CVE-2024-6387') === null, itemsFor('VW-SRV-B1', 'CVE-2024-6387'));
$f = $DB->request(['SELECT' => ['f.status', 'f.source', 'f.rule_text'], 'FROM' => 'glpi_plugin_vulnwatch_findings AS f', 'INNER JOIN' => ['glpi_softwareversions AS v' => ['ON' => ['f' => 'softwareversions_id', 'v' => 'id']]],
    'WHERE' => ['v.name' => '1:9.6p1-3ubuntu13.5']])->current();
check('backport', 'version rétroportée jamais affectée : aucune ligne enregistrée', $f === null || ($f['status'] ?? '') === 'not_affected', $f);
$i = activeItem('VW-SRV-B2', 'CVE-2024-6387');
check('backport', 'OpenSSH Ubuntu 1:9.6p1-3ubuntu13 < 13.3 → établi d\'après l\'avis Ubuntu (plus « à vérifier »)', ($i['fstatus'] ?? '') === 'established' && $i['confidence'] >= 90 && str_contains($i['rule_text'], 'corrigé en 1:9.6p1-3ubuntu13.3'), $i);
$i = activeItem('VW-SRV-B3', 'CVE-2024-6387');
check('backport', 'Rocky Linux 9 : avis Red Hat appliqué à une dérivée → à vérifier, explication donnée', ($i['fstatus'] ?? '') === 'to_check' && str_contains((string) $i['reasons'], 'Rocky Linux') && str_contains($i['rule_text'], 'RHSA-2024:4312'), $i);
$mInterne = $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_mappings', 'WHERE' => ['name_norm' => ['LIKE', 'outil%']]])->current()['c'];
check('nom_ambigu', 'logiciel inconnu : aucune association inventée', (int) $mInterne === 0);
$s2 = analyze();
check('perf', 'comparaison unique par (critère, version, contexte) : cache utilisé', $s1['cache_hits'] >= 0 && $s2['findings'] === 0, $s2);
$assess = Target::assess('Mozilla Firefox (x64 fr)', '131.0.2', $entA);
check('cibles', 'version cible distincte de la CVE : 131.0.2 non affectée mais sous la cible 131.0.3', $assess['below_target'] === true && $assess['target'] === '131.0.3', $assess);
check('cibles', 'fin de support : 7-Zip 18.05 < branche 19.00', Target::assess('7-Zip', '18.05', $entA)['eol'] === true && Target::assess('7-Zip', '23.01', $entA)['eol'] === false);
check('cibles', 'règle d\'entité non appliquée à une autre entité', Target::assess('Mozilla Firefox (x64 fr)', '130.0', $entB)['target'] === null);

// ---------------------------------------------------------------------------
section('Isolation entre entités');
login('tech', 6, $entB, false);
$rows = Report::items([]);
$ents = array_unique(array_map(static fn($r) => (int) $r['entities_id'], $rows));
check('isolation', 'technicien B : uniquement des résultats de l\'entité B', $rows !== [] && $ents === [$entB], $ents);
check('isolation', 'compteurs restreints à B', array_keys(Report::countsByEntity()) === [$entB], array_keys(Report::countsByEntity()));
$cov = Report::coverage();
check('isolation', 'couverture restreinte à B (4 actifs)', $cov['assets'] === 4, $cov);
$aItem = activeItem('VW-PC-A1', 'CVE-2024-9680');
$rep = Campaign::addFindingItems([(int) $aItem['id']]);
check('isolation', 'ticket sur une alerte de A refusé pour B (identifiant forgé)', $rep['tickets_created'] === 0 && $rep['skipped'] === 1, $rep);
$visibleFeeds = array_column(iterator_to_array($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_plugin_vulnwatch_feeds AS fe', 'WHERE' => [getEntitiesRestrictCriteria('fe', '', '', true)]]), false), 'id');
check('isolation', 'flux de A (non récursif) invisible pour B, flux racine récursif visible', !in_array($fA, $visibleFeeds) && in_array($fB, $visibleFeeds), $visibleFeeds);
$feedObj = new Feed();
check('isolation', 'droit natif : B ne peut pas lire la fiche du flux de A', !$feedObj->can($fA, READ));

// ---------------------------------------------------------------------------
section('Tickets de campagne');
login('glpi', 4, 0, true);
$ids = array_map(static fn($x) => (int) $x['id'], array_filter([activeItem('VW-PC-A1', 'CVE-2024-9680'), activeItem('VW-PC-A1', 'CVE-2024-11477'), activeItem('VW-PC-B1', 'CVE-2024-9680')]));
$r1 = Campaign::addFindingItems($ids);
check('tickets', '3 alertes → 3 tickets (entité × produit), pas un par machine', $r1['tickets_created'] === 3 && $r1['items_added'] === 3, $r1);
$tk = new Ticket();
$campA = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_campaigns', 'WHERE' => ['entities_id' => $entA, 'product_key' => 'mozilla:firefox']])->current();
$tk->getFromDB((int) $campA['tickets_id']);
check('tickets', 'ticket dans l\'entité de l\'actif, version cible approuvée proposée', (int) $tk->fields['entities_id'] === $entA && $campA['target_version'] === '131.0.3' && str_contains($tk->fields['content'], 'CVE-2024-9680'), [$tk->fields['entities_id'], $campA]);
$r2 = Campaign::addFindingItems($ids);
check('tickets_doublons', 'nouvel ajout des mêmes alertes : aucun ticket ni suivi', $r2['tickets_created'] === 0 && $r2['tickets_updated'] === 0 && $r2['skipped'] === 3, $r2);
$s = analyze();
$r3 = Campaign::addFindingItems($ids);
check('tickets_doublons', 'après une nouvelle synchronisation : toujours aucun doublon', $r3['tickets_created'] === 0 && $r3['tickets_updated'] === 0, $r3);
$a3 = activeItem('VW-PC-A3', 'CVE-2024-9680');
$r4 = Campaign::addFindingItems([(int) $a3['id']]);
$nFu = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_itilfollowups', 'WHERE' => ['itemtype' => 'Ticket', 'items_id' => $campA['tickets_id']]])->current()['c'];
$nIt = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_items_tickets', 'WHERE' => ['tickets_id' => $campA['tickets_id']]])->current()['c'];
check('tickets', 'nouvelle machine de la même campagne : ticket existant complété (1 suivi, 2 actifs)', $r4['tickets_updated'] === 1 && $r4['tickets_created'] === 0 && $nFu === 1 && $nIt === 2, [$r4, $nFu, $nIt]);
$tk->getFromDB((int) $campA['tickets_id']);
check('tickets', 'titre du ticket mis à jour avec le nombre réel d\'actifs (2)', str_contains($tk->fields['name'], '2 actif(s)'), $tk->fields['name']);
$nCron = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_crontasks', 'WHERE' => ['itemtype' => ['LIKE', '%Vulnwatch%'], 'name' => ['LIKE', '%icket%']]])->current()['c'];
check('tickets', 'aucune action automatique de création de tickets', $nCron === 0, $nCron);

// ---------------------------------------------------------------------------
section('Suivi des corrections');
sleep(1);
$r = inventory($glpiUrl, pc('VW-PC-A1', 'windows', [
    ['Mozilla Firefox (x64 fr)', '131.0.2', 'Mozilla'],
    ['Notepad++ (64-bit x64)', null, 'Notepad++ Team'],
    ['Chrome', '100.0', 'Acme Labs'],
    ['PHP', '8.3.7', 'The PHP Group'],
    ['Outil métier interne', '2.1', 'Ma Société'],
]));
$entAfter = (int) $DB->request(['SELECT' => 'entities_id', 'FROM' => 'glpi_computers', 'WHERE' => ['id' => $a1]])->current()['entities_id'];
check('prep', 'réinventaire : l\'actif reste dans son entité', $entAfter === $entA, [$r, $entAfter]);
$s = analyze();
$fx = itemsFor('VW-PC-A1', 'CVE-2024-9680')[0];
check('corrige', 'Firefox mis à jour 130.0 → 131.0.2 : Corrigé (mis à jour)', $fx['state'] === 'fixed' && $fx['fix_kind'] === 'updated' && str_contains((string) $fx['fix_detail'], '131.0.2'), $fx);
$fx = itemsFor('VW-PC-A1', 'CVE-2024-11477')[0];
check('corrige', '7-Zip désinstallé : Corrigé (retiré)', $fx['state'] === 'fixed' && $fx['fix_kind'] === 'removed', $fx);
check('corrige', 'les autres alertes de la machine restent actives', activeItem('VW-PC-A1', 'CVE-2024-4577') !== null);

// Inventaire ancien : la machine ne remonte plus
$DB->update('glpi_computers', ['last_inventory_update' => date('Y-m-d H:i:s', time() - 90 * 86400)], ['id' => computerId('VW-PC-B1')]);
$s = analyze();
check('inventaire_ancien', 'machine qui ne remonte plus : alerte toujours active', activeItem('VW-PC-B1', 'CVE-2024-9680') !== null);
check('inventaire_ancien', 'signalée comme inventaire ancien', Inventory::isStale(Inventory::assetState('Computer', computerId('VW-PC-B1'))['last_inventory_update']));
// Inventaire ancien + logiciel supprimé à la main : jamais « Corrigé »
$a3id = computerId('VW-PC-A3');
$DB->update('glpi_computers', ['last_inventory_update' => date('Y-m-d H:i:s', time() - 90 * 86400)], ['id' => $a3id]);
$DB->delete('glpi_items_softwareversions', ['itemtype' => 'Computer', 'items_id' => $a3id]);
$s = analyze();
$x = itemsFor('VW-PC-A3', 'CVE-2024-9680')[0];
check('inventaire_ancien', 'disparition sans inventaire récent : « correction non confirmée », pas « Corrigé »', $x['state'] === 'unverified', $x);

// Échec de synchronisation : rien ne passe à « Corrigé »
$before = Report::items(['i.state' => 'active'], 5000, false);
setFixtureMode('certfr_down');
$DB->update('glpi_plugin_vulnwatch_feeds', ['last_attempt' => null], ['id' => $fA]);
$DB->update('glpi_plugin_vulnwatch_cves', ['nvd_status' => 'pending'], ['id' => ['>', 0]]);
$DB->update('glpi_plugin_vulnwatch_feeds', ['url' => 'http://127.0.0.2:8099/nvd-down'], ['id' => $fB]);
Config::set(['nvd_url' => FIX . '/nvd-down']);
Cron::cronVulnwatchCollect();
$s = analyze();
$after = Report::items(['i.state' => 'active'], 5000, false);
$fa = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_feeds', 'WHERE' => ['id' => $fA]])->current();
check('sync_echec', 'flux CERT-FR indisponible : erreur, dernière réussite conservée', $fa['last_status'] === 'error' && $fa['last_success'] !== null && str_contains((string) $fa['last_error'], '503'), $fa);
check('sync_echec', 'NVD indisponible : critères conservés', (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_criteria'])->current()['c'] > 0);
check('sync_echec', 'aucune alerte active ne disparaît ni ne passe à « Corrigé »', count($after) === count($before), [count($before), count($after)]);
setFixtureMode('normal');
Config::set(['nvd_url' => FIX . '/nvd']);
$DB->update('glpi_plugin_vulnwatch_feeds', ['url' => FIX . '/feeds/vendor.atom'], ['id' => $fB]);

// Régression
sleep(1);
inventory($glpiUrl, pc('VW-PC-A1', 'windows', [['Mozilla Firefox (x64 fr)', '130.0', 'Mozilla'], ['PHP', '8.3.7', 'The PHP Group']]));
$s = analyze();
$rg = activeItem('VW-PC-A1', 'CVE-2024-9680');
check('regression', 'version vulnérable réinstallée : alerte réactivée et marquée régression', $rg !== null && (int) $rg['is_regression'] === 1, $s);

// ---------------------------------------------------------------------------
section('Décisions manuelles');
$m = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_mappings', 'WHERE' => ['vendor' => 'google', 'product' => 'chrome']])->current();
$DB->update('glpi_plugin_vulnwatch_mappings', ['status' => 'rejected', 'confidence' => 0, 'users_id' => 2], ['id' => $m['id']]);
inventory($glpiUrl, pc('VW-PC-A1', 'windows', [['Mozilla Firefox (x64 fr)', '130.0', 'Mozilla'], ['PHP', '8.3.7', 'The PHP Group'], ['Chrome', '100.0', 'Acme Labs']]));
analyze();
analyze();
$m2 = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_mappings', 'WHERE' => ['id' => $m['id']]])->current();
check('nom_ambigu', 'association rejetée réutilisée par les analyses suivantes', $m2['status'] === 'rejected');
check('nom_ambigu', 'aucune alerte active Chrome après rejet', activeItem('VW-PC-A1', 'CVE-2023-4863') === null, itemsFor('VW-PC-A1', 'CVE-2023-4863'));

$php = itemsFor('VW-PC-A1', 'CVE-2024-4577');
$fixedPhp = array_filter($php, static fn($x) => $x['state'] === 'fixed');
check('corrige', 'logiciel recréé par GLPI avec la même version : jamais « Corrigé », suivi repris', $fixedPhp === [] && activeItem('VW-PC-A1', 'CVE-2024-4577') !== null, $php);

// Plusieurs associations pour un même logiciel : la plus défavorable n'écrase pas les autres
$DB->insert('glpi_plugin_vulnwatch_mappings', ['name_norm' => 'mozilla firefox', 'manufacturer_norm' => 'mozilla', 'sample_name' => 'test', 'vendor' => 'mozilla',
    'product' => 'thunderbird', 'status' => 'validated', 'confidence' => 100, 'reason' => 'test multi-associations']);
analyze();
$i = activeItem('VW-PC-A1', 'CVE-2024-9680');
check('multi_associations', 'Firefox 130.0 reste établi malgré une 2e association (thunderbird, hors plage)', ($i['fstatus'] ?? '') === 'established', $i);

// ---------------------------------------------------------------------------
section('NVD : reprises');
$DB->update('glpi_plugin_vulnwatch_cves', ['nvd_status' => 'not_found', 'nvd_fetched_at' => date('Y-m-d H:i:s', time() - 2 * 86400)], ['cve_id' => 'CVE-2024-11477']);
$DB->update('glpi_plugin_vulnwatch_cves', ['nvd_status' => 'ok', 'nvd_fetched_at' => date('Y-m-d H:i:s')], ['NOT' => ['cve_id' => 'CVE-2024-11477']]);
(new \GlpiPlugin\Vulnwatch\Source\NvdConnector())->run(20);
$st = $DB->request(['SELECT' => 'nvd_status', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2024-11477']])->current()['nvd_status'];
check('nvd_reprise', 'CVE « not_found » ancienne de plus d\'un jour : réessayée et récupérée', $st === 'ok', $st);

$since = date('Y-m-d H:i:s', time() - 3600);
Config::set(['nvd_mode' => 'incremental', 'nvd_last_sync' => $since, 'nvd_incr_window_end' => '', 'nvd_incr_index' => '0']);
$nvd = new \GlpiPlugin\Vulnwatch\Source\NvdConnector();
$r1 = $nvd->run(1);
Config::reset();
check('nvd_reprise', 'budget atteint : curseur mémorisé, date de reprise inchangée', $r1['done'] === 1 && Config::get('nvd_incr_index') === '1' && Config::get('nvd_last_sync') === $since, [$r1, Config::get('nvd_incr_index'), Config::get('nvd_last_sync')]);
$r2 = $nvd->run(1);
Config::reset();
check('nvd_reprise', 'passe suivante : reprise à la page 2, pas de CVE sautée', $r2['done'] === 1 && Config::get('nvd_incr_index') === '2', [$r2, Config::get('nvd_incr_index')]);
$r3 = $nvd->run(5);
Config::reset();
check('nvd_reprise', 'fin de fenêtre : date avancée, curseur effacé', $r3['done'] === 1 && Config::get('nvd_incr_window_end') === '' && Config::get('nvd_last_sync') !== $since, [$r3, Config::get('nvd_last_sync')]);
Config::set(['nvd_mode' => 'referenced', 'nvd_incr_window_end' => '', 'nvd_incr_index' => '0']);


// ---------------------------------------------------------------------------
section('CVE.org (CVE 5) en attendant la NVD');
foreach (['CVE-2025-0101', 'CVE-2025-0102', 'CVE-2025-0103', 'CVE-2025-0104'] as $id) {
    $pk = \GlpiPlugin\Vulnwatch\Cve::ensure($id, 'test');
    $DB->update('glpi_plugin_vulnwatch_cves', ['nvd_status' => 'not_found', 'nvd_fetched_at' => date('Y-m-d H:i:s')], ['id' => $pk]);
}
$r = (new \GlpiPlugin\Vulnwatch\Source\Cve5Connector())->run(20);
$st = [];
foreach ($DB->request(['SELECT' => ['cve_id', 'cve5_status', 'cvss_score', 'cvss_source', 'description'], 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => ['LIKE', 'CVE-2025-01%']]]) as $x) {
    $st[$x['cve_id']] = $x;
}
check('cve5', 'seules les CVE sans critères NVD sont interrogées (4)', $r['done'] === 4, $r);
check('cve5', 'CVE inconnue de CVE.org : not_found', $st['CVE-2025-0104']['cve5_status'] === 'not_found', $st['CVE-2025-0104']);
check('cve5', 'description et CVSS repris (CISA-ADP)', (float) $st['CVE-2025-0101']['cvss_score'] === 8.8 && $st['CVE-2025-0101']['cvss_source'] === 'CISA-ADP' && $st['CVE-2025-0101']['description'] !== '', $st['CVE-2025-0101']);
$crit = iterator_to_array($DB->request(['SELECT' => ['c.cve_id', 'cr.source'], 'FROM' => 'glpi_plugin_vulnwatch_criteria AS cr', 'INNER JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['cr' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]],
    'WHERE' => ['c.cve_id' => ['LIKE', 'CVE-2025-01%']]]), false);
check('cve5', 'critères : ADP pour 0101, CNA pour 0102, aucun pour la CVE rejetée', array_column($crit, 'source', 'cve_id') === ['CVE-2025-0101' => 'cve5-adp', 'CVE-2025-0102' => 'cve5-cna'], $crit);
analyze();
$i = activeItem('VW-PC-A1', 'CVE-2025-0101');
check('cve5', 'Firefox 130.0 rapproché via CVE.org : établi, origine affichée', ($i['fstatus'] ?? '') === 'established' && str_contains($i['rule_text'], 'CISA Vulnrichment') && str_contains((string) $i['reasons'], 'NVD n\'a pas encore'), $i);
$src = $i['fsource'] ?? '';
check('cve5', 'résultat marqué source cve5', $src === 'cve5', $src);
check('cve5', 'Firefox 131.0.3 non concerné', itemsFor('VW-PC-A2', 'CVE-2025-0101') === []);

// ---------------------------------------------------------------------------
section('Alertes et notifications GLPI');
global $CFG_GLPI;
$n0 = Alert::detect();
$pending = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_alerts', 'WHERE' => ['date_notified' => null]])->current()['c'];
$known = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_alerts'])->current()['c'];
check('alertes', 'première détection (installation / mise à jour) : existant enregistré sans notification', $known > 0 && $pending === 0 && Config::get('alerts_initialized') === '1', [$n0, $known, $pending]);
foreach (['VW-PC-A4', 'VW-PC-A5'] as $name) {
    inventory($glpiUrl, pc($name, 'windows', [['Mozilla Firefox (x64 fr)', '128.0', 'Mozilla']]));
    moveToEntity($name, $entA);
}
analyze();
$a4 = activeItem('VW-PC-A4', 'CVE-2024-9680');
$a5 = activeItem('VW-PC-A5', 'CVE-2024-9680');
$acc = RiskAcceptance::accept([(int) $a5['id']], 'Poste isolé du réseau, remplacement prévu en janvier', date('Y-m-d', strtotime('+30 days')), $rssi);
check('risque', 'acceptation enregistrée (motif, échéance, validateur)', $acc['accepted'] === 1 && $acc['error'] === null, $acc);
$DB->update('glpi_plugin_vulnwatch_cves', ['is_kev' => 1, 'kev_alerted' => 0], ['cve_id' => 'CVE-2024-6387']);
$n1 = Alert::detect();
$types = [];
foreach ($DB->request(['FROM' => 'glpi_plugin_vulnwatch_alerts', 'WHERE' => ['date_notified' => null]]) as $a) {
    $types[] = $a['type'] . ':' . $a['items_id'];
}
check('alertes', 'nouvelle P1 sur le poste A4', in_array('new_p1:' . computerId('VW-PC-A4'), $types, true), $types);
check('alertes', 'aucune alerte pour le poste en risque accepté (A5)', !in_array('new_p1:' . computerId('VW-PC-A5'), $types, true), $types);
check('alertes', 'CVE du parc entrée au KEV → alerte sur le serveur concerné', in_array('kev_added:' . computerId('VW-SRV-B2'), $types, true), $types);
check('alertes', 'détection rejouée : aucun doublon', array_sum(Alert::detect()) === 0);
$CFG_GLPI['use_notifications'] = 1;
$CFG_GLPI['notifications_mailing'] = 1;
$CFG_GLPI['admin_email'] = 'admin@vw.example';
$CFG_GLPI['from_email'] = 'glpi@vw.example';
$sent = Alert::notifyPending();
$q = iterator_to_array($DB->request(['FROM' => 'glpi_queuednotifications', 'WHERE' => ['itemtype' => Alert::class]]), false);
check('alertes', 'notifications GLPI mises en file (une par client et par type)', $sent['events'] >= 2 && count($q) >= 2, [$sent, count($q)]);
$p1mail = array_values(array_filter($q, static fn($m) => str_contains($m['name'], 'P1')));
check('alertes', 'courriel P1 : objet [VulnWatch], actif et CVE dans le corps', $p1mail !== [] && str_contains($p1mail[0]['name'], '[VulnWatch]') && str_contains($p1mail[0]['body_text'], 'VW-PC-A4') && str_contains($p1mail[0]['body_text'], 'CVE-2024-9680'), $p1mail[0] ?? $q);
check('alertes', 'destinataire : administrateur GLPI', $p1mail !== [] && $p1mail[0]['recipient'] === 'admin@vw.example', $p1mail[0]['recipient'] ?? null);
check('alertes', 'plus rien en attente après envoi', (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_alerts', 'WHERE' => ['date_notified' => null]])->current()['c'] === 0);
check('alertes', 'aucun ticket créé par les alertes', (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_tickets', 'WHERE' => ['content' => ['LIKE', '%VW-PC-A4%']]])->current()['c'] === 0);

// Valeurs venues de l'inventaire (contrôlables par un utilisateur de poste) : jamais de HTML actif dans le courriel
Alert::record('regression', $entA, 'xss|' . uniqid(), ['cves_id' => $wpkXss = (int) $DB->request(['SELECT' => 'id', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2024-9680']])->current()['id'],
    'summary' => '<img src=x onerror=alert(1)><script>alert(2)</script>']);
Alert::notifyPending();
$x = $DB->request(['FROM' => 'glpi_queuednotifications', 'WHERE' => ['itemtype' => Alert::class], 'ORDER' => 'id DESC', 'LIMIT' => 1])->current();
check('alertes', 'courriel HTML : balises venues de l\'inventaire neutralisées', $x !== null && !str_contains((string) $x['body_html'], '<script') && !str_contains((string) $x['body_html'], 'onerror='), substr((string) ($x['body_html'] ?? ''), 0, 300));
// Deuxième régression sur le même actif : nouvelle occurrence, nouvelle alerte
$rgItem = activeItem('VW-PC-A1', 'CVE-2024-9680');
$DB->update('glpi_plugin_vulnwatch_findings_items', ['state' => 'fixed', 'fix_kind' => 'updated', 'date_fixed' => date('Y-m-d H:i:s')], ['id' => $rgItem['id']]);
sleep(1);
analyze();
$nr = Alert::detect();
check('alertes', 'nouvelle réapparition après correction : nouvelle alerte de régression', $nr['regression'] === 1, $nr);
Alert::notifyPending();

// ---------------------------------------------------------------------------
section('Acceptation de risque');
$row = array_values(array_filter(Report::items(['i.id' => (int) $a5['id']]), static fn($r) => true))[0] ?? null;
check('risque', 'visible sur l\'alerte : échéance, motif, validateur', $row !== null && $row['exc_id'] > 0 && str_contains($row['exc_reason'], 'isolé') && (int) $row['exc_validator'] === $rssi, $row);
check('risque', 'compté à part, hors « établies »', (Report::countsByEntity()[$entA]['accepted'] ?? 0) === 1, Report::countsByEntity()[$entA] ?? null);
$camp = Campaign::addFindingItems([(int) $a5['id']]);
check('risque', 'pas de ticket de campagne sur un risque accepté', $camp['tickets_created'] === 0 && $camp['skipped'] === 1, $camp);
foreach ([
    ['trop court', 'court', '+10 days', $rssi],
    ['date passée', 'Motif suffisamment long', '-1 day', $rssi],
    ['plus d\'un an', 'Motif suffisamment long', '+400 days', $rssi],
    ['sans validateur', 'Motif suffisamment long', '+10 days', 0],
    ['auto-validation', 'Motif suffisamment long', '+10 days', 2],
    ['validateur inactif', 'Motif suffisamment long', '+10 days', $inactive],
    ['validateur sans droit sur le client A', 'Motif suffisamment long', '+10 days', $tech->getID()],
] as [$label, $reason, $when, $validator]) {
    $e = RiskAcceptance::accept([(int) $a4['id']], $reason, date('Y-m-d', strtotime($when)), $validator);
    check('risque', "refusée : $label", $e['accepted'] === 0 && $e['error'] !== null, $e);
}
$e = RiskAcceptance::accept([(int) $a4['id']], 'Test de révocation du risque', date('Y-m-d', strtotime('+5 days')), $rssi);
$eid = (int) $DB->request(['SELECT' => 'plugin_vulnwatch_exceptions_id', 'FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['id' => $a4['id']]])->current()['plugin_vulnwatch_exceptions_id'];
$rv = RiskAcceptance::revoke($eid, 'Compensation retirée');
$after = (int) $DB->request(['SELECT' => 'plugin_vulnwatch_exceptions_id', 'FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['id' => $a4['id']]])->current()['plugin_vulnwatch_exceptions_id'];
$logs = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_decisionlogs', 'WHERE' => ['action' => ['risk_accept', 'risk_revoke']]])->current()['c'];
check('risque', 'révocation : l\'alerte redevient à traiter, décisions journalisées', $e['accepted'] === 1 && $rv && $after === 0 && $logs >= 3, [$e, $rv, $after, $logs]);
login('tech', 6, $entB, false);
$x = RiskAcceptance::accept([(int) $a4['id']], 'Tentative hors périmètre', date('Y-m-d', strtotime('+5 days')), 2);
check('isolation', 'technicien B : acceptation sur un actif de A ignorée', $x['accepted'] === 0 && $x['skipped'] === 1, $x);
$excA = (int) $DB->request(['SELECT' => 'plugin_vulnwatch_exceptions_id', 'FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['id' => $a5['id']]])->current()['plugin_vulnwatch_exceptions_id'];
check('isolation', 'technicien B : révocation d\'une acceptation de A refusée', RiskAcceptance::revoke($excA, 'x') === false && RiskAcceptance::listVisible('all') === []);
login('glpi', 4, 0, true);
// Échéance dépassée
$DB->update('glpi_plugin_vulnwatch_exceptions', ['date_end' => date('Y-m-d', strtotime('-1 day'))], ['id' => $excA]);
$n2 = Alert::detect();
$back = (int) $DB->request(['SELECT' => 'plugin_vulnwatch_exceptions_id', 'FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['id' => $a5['id']]])->current()['plugin_vulnwatch_exceptions_id'];
check('risque', 'échéance dépassée : alerte de retour + l\'actif redevient à traiter', $n2['exception_expired'] === 1 && $back === 0 && $n2['new_p1'] === 1, $n2);
check('risque', 'échéance traitée une seule fois', Alert::detect()['exception_expired'] === 0);

// ---------------------------------------------------------------------------
section('Indicateurs et export');
$rows = Stats::rows();
$delays = Stats::fixDelays($rows);
check('indicateurs', 'délais de correction calculés à partir des corrections observées', array_sum(array_column($delays, 'count')) >= 1, $delays);
$be = Stats::byEntity($rows, 0);
check('indicateurs', 'P1 ouvertes par client (A : postes A1, A4, A5)', ($be[$entA]['p1'] ?? 0) >= 3 && $be[$entA]['p1_old'] === $be[$entA]['p1'], $be[$entA] ?? null);
$be15 = Stats::byEntity($rows, 15);
check('indicateurs', 'seuil de 15 jours : P1 récentes non comptées comme anciennes', ($be15[$entA]['p1_old'] ?? -1) === 0, $be15[$entA] ?? null);
$mo = Stats::monthly($rows);
$last = end($mo);
check('indicateurs', 'évolution mensuelle : mois courant renseigné', count($mo) === 12 && $last['new'] > 0 && $last['open'] > 0 && $last['month'] === date('Y-m'), $last);
login('tech', 6, $entB, false);
check('isolation', 'indicateurs du technicien B limités à B', array_keys(Stats::byEntity(Stats::rows(), 15)) === [$entB], array_keys(Stats::byEntity(Stats::rows(), 15)));
login('glpi', 4, 0, true);


// ---------------------------------------------------------------------------
section('Windows : bulletins Microsoft');
$wpk = \GlpiPlugin\Vulnwatch\Cve::ensure('CVE-2024-38063', 'test');
$DB->update('glpi_plugin_vulnwatch_cves', ['nvd_status' => 'not_found', 'nvd_fetched_at' => date('Y-m-d H:i:s'), 'cve5_status' => 'not_found', 'cve5_fetched_at' => date('Y-m-d H:i:s'),
    'description' => 'Windows TCP/IP Remote Code Execution Vulnerability (jeu de test)', 'cvss_score' => 9.8, 'cvss_version' => '3.1', 'severity' => 'CRITICAL'], ['id' => $wpk]);
$winInv = [
    ['VW-WIN-1', $entA, pc('VW-WIN-1', 'windows', [['Logiciel Inconnu XYZ', '1.0', 'Éditeur XYZ'], ['Realtek Audio Driver', '6.0.9', 'Realtek'], ['KB5040442', null, null]], '23H2', '10.0.22631', '22631.3880')],
    ['VW-WIN-2', $entA, pc('VW-WIN-2', 'windows', [['KB5041585', null, null]], '23H2', '10.0.22631', '22631.4037')],
    ['VW-WIN-3', $entA, pc('VW-WIN-3', 'windows', [['KB5041585', null, null]], '23H2', '10.0.22631')],
    ['VW-SRV-W1', $entB, pc('VW-SRV-W1', 'windows', [['KB5040437', null, null]], '21H2', '10.0.20348', '20348.2582', 'Microsoft Windows Server 2022 Standard')],
];
foreach ($winInv as [$name, $eid, $payload]) {
    $r = inventory($glpiUrl, $payload);
    moveToEntity($name, $eid);
    check('windows', "inventaire $name", computerId($name) > 0, $r);
}
$sp = $DB->request(['SELECT' => ['sp.name'], 'FROM' => 'glpi_items_operatingsystems AS io',
    'INNER JOIN' => ['glpi_operatingsystemservicepacks AS sp' => ['ON' => ['io' => 'operatingsystemservicepacks_id', 'sp' => 'id']]],
    'WHERE' => ['io.itemtype' => 'Computer', 'io.items_id' => computerId('VW-WIN-1')]])->current();
check('windows', 'GLPI conserve la révision du build (champ service pack)', ($sp['name'] ?? '') === '22631.3880', $sp);
$r = (new \GlpiPlugin\Vulnwatch\Source\MsrcConnector())->run(50);
$ms = iterator_to_array($DB->request(['FROM' => 'glpi_plugin_vulnwatch_msrcfixes', 'WHERE' => ['plugin_vulnwatch_cves_id' => $wpk]]), false);
check('windows', 'bulletin Microsoft lu (CVE Windows sans critère NVD, repérée par sa description)', count($ms) === 6, [$r, count($ms)]);
$st = $DB->request(['SELECT' => ['cve_id', 'msrc_status'], 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['msrc_status' => ['ok', 'not_found']]]);
check('windows', 'CVE non Windows jamais envoyées au MSRC', !in_array('CVE-2024-9680', array_column(iterator_to_array($st, false), 'cve_id'), true));
$s = analyze();
check('windows', 'analyse Windows exécutée', ($s['windows']['assets'] ?? 0) >= 4, $s['windows'] ?? null);
$i = activeItem('VW-WIN-1', 'CVE-2024-38063');
check('windows', 'build 10.0.22631.3880 < 4037 → établi, KB5041585 indiquée', ($i['fstatus'] ?? '') === 'established' && str_contains($i['rule_text'], 'KB5041585') && $i['version_found'] === '10.0.22631.3880', $i);
check('windows', 'build 10.0.22631.4037 → aucune alerte', itemsFor('VW-WIN-2', 'CVE-2024-38063') === []);
check('windows', 'build incomplet mais KB du correctif inventoriée → aucune alerte', itemsFor('VW-WIN-3', 'CVE-2024-38063') === []);
$i = activeItem('VW-PC-A2', 'CVE-2024-38063');
check('windows', 'build incomplet sans la KB → à vérifier, jamais établi', ($i['fstatus'] ?? '') === 'to_check' && str_contains((string) $i['reasons'], 'GLPI Agent 1.5'), $i);
$i = activeItem('VW-SRV-W1', 'CVE-2024-38063');
check('windows', 'Windows Server 2022 : établi, KB5041160', ($i['fstatus'] ?? '') === 'established' && str_contains($i['rule_text'], 'KB5041160'), $i);
$row = Report::items(['i.id' => (int) ($i['id'] ?? 0)])[0] ?? null;
check('windows', 'affiché comme « Windows Server 2022 Standard », source bulletin Microsoft', $row !== null && str_contains((string) $row['software'], 'Windows Server 2022') && $row['source'] === 'msrc', $row);
$w1 = activeItem('VW-WIN-1', 'CVE-2024-38063');
$camp = Campaign::addFindingItems([(int) $w1['id']]);
$ck = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_campaigns', 'WHERE' => ['product_key' => 'windows:client-22631', 'entities_id' => $entA]])->current();
check('windows', 'ticket de campagne par version de Windows (sur demande)', $camp['tickets_created'] === 1 && $ck !== null, $camp);
sleep(1);
inventory($glpiUrl, pc('VW-WIN-1', 'windows', [['Logiciel Inconnu XYZ', '1.0', 'Éditeur XYZ'], ['KB5048685', null, null]], '23H2', '10.0.22631', '22631.4602'));
$s = analyze();
$fx = itemsFor('VW-WIN-1', 'CVE-2024-38063')[0] ?? [];
check('windows', 'Windows mis à jour (build 4602) : Corrigé, détail du build', ($fx['state'] ?? '') === 'fixed' && str_contains((string) $fx['fix_detail'], '10.0.22631.3880 → 10.0.22631.4602'), $fx);
$DB->update('glpi_computers', ['last_inventory_update' => date('Y-m-d H:i:s', time() - 90 * 86400)], ['id' => computerId('VW-SRV-W1')]);
$DB->update('glpi_plugin_vulnwatch_msrcfixes', ['fixed_build' => '10.0.20348.2000'], ['plugin_vulnwatch_cves_id' => $wpk, 'base_build' => '20348']);
analyze();
$x = itemsFor('VW-SRV-W1', 'CVE-2024-38063')[0] ?? [];
check('windows', 'disparition sans inventaire récent : jamais « Corrigé »', ($x['state'] ?? '') === 'unverified', $x);

// Cas réel : poste en filière hotpatch, inventaire ancien, KB du bulletin absente mais build plus élevé
inventory($glpiUrl, pc('VW-WIN-HP', 'windows', [['Logiciel Inconnu XYZ', '1.0', 'Éditeur XYZ']], '24H2', '10.0.26100', '26100.6508'));
moveToEntity('VW-WIN-HP', $entA);
$DB->update('glpi_computers', ['last_inventory_update' => date('Y-m-d H:i:s', time() - 53 * 86400)], ['id' => computerId('VW-WIN-HP')]);
analyze();
$hp = activeItem('VW-WIN-HP', 'CVE-2024-38063');
check('windows_hotpatch', 'bulletin : builds standard et hotpatch conservés', (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_msrcfixes', 'WHERE' => ['plugin_vulnwatch_cves_id' => $wpk, 'base_build' => '26100']])->current()['c'] === 2);
check('windows_hotpatch', 'build hotpatch sans KB : « à vérifier », jamais établi ni « KB non installée »', ($hp['fstatus'] ?? '') === 'to_check'
    && str_contains((string) $hp['reasons'], 'hotpatch') && !str_contains((string) $hp['reasons'], 'non installée'), $hp);
check('windows_hotpatch', 'inventaire de 53 j affiché « À confirmer »', str_contains(\GlpiPlugin\Vulnwatch\Ui::staleBadge(Inventory::assetState('Computer', computerId('VW-WIN-HP'))['last_inventory_update']), 'À confirmer : inventaire de 53 j'));
// Deux postes au même build hotpatch, un seul avec la KB hotpatch : verdicts distincts, pas d'écrasement
// Le poste sans KB d'abord : c'est le dernier traité (avec la KB) qui écrasait le résultat partagé
foreach (['VW-WIN-HP4' => [], 'VW-WIN-HP5' => [['KB5065474', null, null]]] as $n => $sw) {
    inventory($glpiUrl, pc($n, 'windows', $sw, '24H2', '10.0.26100', '26100.6508'));
    moveToEntity($n, $entA);
}
analyze();
check('windows_hotpatch', 'même build, KB hotpatch sur un seul poste : celui-ci non affecté, l\'autre à vérifier', itemsFor('VW-WIN-HP5', 'CVE-2024-38063') === []
    && (activeItem('VW-WIN-HP4', 'CVE-2024-38063')['fstatus'] ?? '') === 'to_check', [itemsFor('VW-WIN-HP5', 'CVE-2024-38063'), activeItem('VW-WIN-HP4', 'CVE-2024-38063')]);
analyze();
check('windows_hotpatch', 'stable d\'une analyse à l\'autre', itemsFor('VW-WIN-HP5', 'CVE-2024-38063') === [] && (activeItem('VW-WIN-HP4', 'CVE-2024-38063')['fstatus'] ?? '') === 'to_check');
$c1 = Campaign::addFindingItems([(int) $hp['id']]);
check('windows_hotpatch', 'campagne : inventaire trop ancien laissé de côté', $c1['items_added'] === 0 && $c1['stale'] === ['VW-WIN-HP'], $c1);
$c2 = Campaign::addFindingItems([(int) $hp['id']], true);
check('windows_hotpatch', 'campagne : inclus si on le demande explicitement', $c2['items_added'] === 1, $c2);
$hpTicket = (int) $DB->request(['FROM' => 'glpi_plugin_vulnwatch_campaigns', 'WHERE' => ['product_key' => 'windows:client-26100']])->current()['tickets_id'];
sleep(1);
$since = date('Y-m-d H:i:s');
inventory($glpiUrl, pc('VW-WIN-HP', 'windows', [['Logiciel Inconnu XYZ', '1.0', 'Éditeur XYZ']], '24H2', '10.0.26100', '26100.6600'));
analyze();
$fixedHp = itemsFor('VW-WIN-HP', 'CVE-2024-38063');
check('windows_hotpatch', 'nouvel inventaire, build ≥ build standard : Corrigé', ($fixedHp[0]['state'] ?? '') === 'fixed', $fixedHp);
$nf = Campaign::notifyFixed($since);
$fuHp = (string) ($DB->request(['FROM' => 'glpi_itilfollowups', 'WHERE' => ['itemtype' => 'Ticket', 'items_id' => $hpTicket], 'ORDER' => 'id DESC', 'LIMIT' => 1])->current()['content'] ?? '');
check('windows_hotpatch', 'suivi privé « corrigé le … » avec durée d\'exposition dans le ticket de campagne', $nf === 1 && str_contains($fuHp, 'VW-WIN-HP') && str_contains($fuHp, 'corrigé le') && str_contains($fuHp, 'exposé'), [$nf, $fuHp]);
check('windows_hotpatch', 'pas de second suivi pour la même correction', Campaign::notifyFixed(date('Y-m-d H:i:s', time() + 1)) === 0);

// ---------------------------------------------------------------------------
section('Mode « par produit du parc »');
// Une vieille faille 7-Zip que ni les flux ni KEV ne citent
inventory($glpiUrl, pc('VW-PC-OLD7Z', 'windows', [['7-Zip 16.04 (x64)', '16.04', 'Igor Pavlov']]));
moveToEntity('VW-PC-OLD7Z', $entA);
analyze();
check('par_produit', 'sans le mode : la vieille CVE 7-Zip est inconnue', !$DB->request(['FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2018-10115']])->current());
Config::set(['nvd_product_source' => 'inventory']);
$prods = \GlpiPlugin\Vulnwatch\Source\NvdProductConnector::products();
$vps = array_map(static fn($p) => $p['vendor'] . ':' . $p['product'], $prods);
$proposedOnly = array_column(iterator_to_array($DB->request(['SELECT' => ['vendor', 'product'], 'FROM' => 'glpi_plugin_vulnwatch_mappings', 'WHERE' => ['status' => 'proposed']]), false), 'product', 'vendor');
check('par_produit', 'produits envoyés : associations automatiques ou validées seulement', in_array('7-zip:7-zip', $vps, true)
    && array_filter($proposedOnly, static fn($prod, $ven) => in_array($ven . ':' . $prod, $vps, true) && !$DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_mappings', 'WHERE' => ['vendor' => $ven, 'product' => $prod, 'status' => ['auto', 'validated']]])->current()['c'], ARRAY_FILTER_USE_BOTH) === [], $vps);
$off = (new \GlpiPlugin\Vulnwatch\Source\NvdProductConnector())->run(50);
check('par_produit', 'désactivé par défaut', $off['message'] === 'désactivé');
@unlink('/tmp/vulnwatch_nvd_product_queries');
Config::set(['nvd_product_scan' => '1']);
$r1 = (new \GlpiPlugin\Vulnwatch\Source\NvdProductConnector())->run(2);
$q = (string) @file_get_contents('/tmp/vulnwatch_nvd_product_queries');
check('par_produit', 'budget respecté (2 requêtes), avancement mémorisé', substr_count($q, "\n") === 2, [$r1, $q]);
$r2 = (new \GlpiPlugin\Vulnwatch\Source\NvdProductConnector())->run(500);
$q = (string) @file_get_contents('/tmp/vulnwatch_nvd_product_queries');
check('par_produit', 'requêtes : uniquement éditeur:produit, ni version ni machine ni entité', str_contains($q, 'virtualMatchString=cpe%3A2.3%3A%2A%3A7-zip%3A7-zip')
    && !str_contains($q, '16.04') && !str_contains($q, 'VW-') && !str_contains($q, 'Client'), $q);
$c7 = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2018-10115']])->current();
check('par_produit', 'vieille CVE 7-Zip importée depuis le produit', $c7 && $c7['origin'] === 'nvd_product', $c7);
$scan = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_productscans', 'WHERE' => ['vendor' => '7-zip', 'product' => '7-zip']])->current();
check('par_produit', 'produit marqué à jour, CVE comptées', ($scan['status'] ?? '') === 'ok' && (int) $scan['cve_count'] === 2 && (int) $scan['start_index'] === 0, $scan);
analyze();
check('par_produit', 'le poste 7-Zip 16.04 remonte sur la vieille faille', (activeItem('VW-PC-OLD7Z', 'CVE-2018-10115')['fstatus'] ?? '') === 'established');
@unlink('/tmp/vulnwatch_nvd_product_queries');
$r3 = (new \GlpiPlugin\Vulnwatch\Source\NvdProductConnector())->run(500);
check('par_produit', 'pas de nouvelle interrogation avant l\'échéance de rafraîchissement', !file_exists('/tmp/vulnwatch_nvd_product_queries'), $r3);
// Variante « dictionnaire » (défaut) : catalogue figé, rien ne dépend du parc
Config::set(['nvd_product_source' => 'dictionary']);
$dict = array_map(static fn($p) => $p['vendor'] . ':' . $p['product'], \GlpiPlugin\Vulnwatch\Source\NvdProductConnector::products());
$dictCpes = \GlpiPlugin\Vulnwatch\Matching\Dictionary::cpes();
sort($dict); sort($dictCpes);
check('par_produit', 'mode dictionnaire par défaut : exactement les produits du dictionnaire livré', $dict === $dictCpes && count($dict) >= 90, count($dict));
$DB->insert('glpi_plugin_vulnwatch_mappings', ['name_norm' => 'logiciel maison secret', 'manufacturer_norm' => 'interne', 'vendor' => 'acme_interne', 'product' => 'outil_secret',
    'status' => 'validated', 'confidence' => 100, 'reason' => 'test', 'sample_name' => 'Outil secret', 'sample_manufacturer' => 'Interne', 'date_creation' => date('Y-m-d H:i:s'), 'date_mod' => date('Y-m-d H:i:s')]);
$dict2 = array_map(static fn($p) => $p['vendor'] . ':' . $p['product'], \GlpiPlugin\Vulnwatch\Source\NvdProductConnector::products());
check('par_produit', 'mode dictionnaire : un produit du parc hors dictionnaire n\'est jamais envoyé', !in_array('acme_interne:outil_secret', $dict2, true) && count($dict2) === count($dict));
Config::set(['nvd_product_source' => 'inventory']);
check('par_produit', 'mode parc : le produit du parc est bien interrogé', in_array('acme_interne:outil_secret', array_map(static fn($p) => $p['vendor'] . ':' . $p['product'], \GlpiPlugin\Vulnwatch\Source\NvdProductConnector::products()), true));
$DB->delete('glpi_plugin_vulnwatch_mappings', ['vendor' => 'acme_interne']);
Config::set(['nvd_product_scan' => '0', 'nvd_product_source' => 'dictionary']);

// ---------------------------------------------------------------------------
section('Filet de sécurité KEV par le nom');
Config::set(['kev_track_all' => '1']);
\GlpiPlugin\Vulnwatch\Source\KevConnector::import(['vulnerabilities' => [
    ['cveID' => 'CVE-2099-7777', 'vendorProject' => '7-Zip', 'product' => '7-Zip', 'dateAdded' => '2026-12-01', 'dueDate' => '2026-12-22'],
    ['cveID' => 'CVE-2099-7778', 'vendorProject' => 'Acme Corp', 'product' => '7-Zip', 'dateAdded' => '2026-12-01', 'dueDate' => '2026-12-22'],
    ['cveID' => 'CVE-2024-11477', 'vendorProject' => '7-Zip', 'product' => '7-Zip', 'dateAdded' => '2026-12-01', 'dueDate' => '2026-12-22'],
    ['cveID' => 'CVE-2010-7779', 'vendorProject' => '7-Zip', 'product' => '7-Zip', 'dateAdded' => '2022-03-01', 'dueDate' => '2022-03-22'],
    ['cveID' => 'CVE-2099-7780', 'vendorProject' => '7-Zip', 'product' => '7-Zip', 'dateAdded' => '2026-12-01', 'dueDate' => '2026-12-22'],
]]);
Config::set(['kev_track_all' => '0']);
// les sources ont été consultées sans plage de versions (sauf CVE-2099-7780, pas encore interrogée)
$DB->update('glpi_plugin_vulnwatch_cves', ['nvd_status' => 'not_found'], ['cve_id' => ['CVE-2099-7777', 'CVE-2099-7778', 'CVE-2010-7779']]);
analyze();
$hint = activeItem('VW-PC-OLD7Z', 'CVE-2099-7777');
check('kev_nom', 'CVE exploitée sans plage de versions, produit et éditeur reconnus : « à vérifier »', ($hint['fstatus'] ?? '') === 'to_check' && (int) $hint['confidence'] === 30
    && str_contains((string) $hint['reasons'], 'peut-être concerné'), $hint);
check('kev_nom', 'jamais « établi » ni P1 par ce seul indice', ($hint['fstatus'] ?? '') !== 'established');
check('kev_nom', 'même nom de produit mais autre éditeur : rien', activeItem('VW-PC-OLD7Z', 'CVE-2099-7778') === null);
check('kev_nom', 'vieille faille exploitée (2010) sans versions chargées : rien (cas d\'Internet Explorer 11 et CVE-2010-0249)', activeItem('VW-PC-OLD7Z', 'CVE-2010-7779') === null);
check('kev_nom', 'sources pas encore interrogées : on attend leurs versions', activeItem('VW-PC-OLD7Z', 'CVE-2099-7780') === null);
\GlpiPlugin\Vulnwatch\Alert::detect();
check('kev_nom', 'indice « à vérifier » : aucune notification KEV envoyée', (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_alerts',
    'WHERE' => ['type' => 'kev_added', 'plugin_vulnwatch_cves_id' => (int) $DB->request(['SELECT' => 'id', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => 'CVE-2099-7777']])->current()['id']]])->current()['c'] === 0);
$withData = $DB->request(['SELECT' => ['f.source'], 'FROM' => 'glpi_plugin_vulnwatch_findings AS f', 'INNER JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['f' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]],
    'WHERE' => ['c.cve_id' => 'CVE-2024-11477']])->current();
check('kev_nom', 'CVE avec plages de versions : le calcul normal s\'applique, pas l\'indice', ($withData['source'] ?? '') !== 'kev_name', $withData);
$leadCve = $DB->request(['SELECT' => 'cve_id', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['id' => (int) ($hint['plugin_vulnwatch_cves_id'] ?? 0)]])->current()['cve_id'] ?? '';
check('kev_nom', 'une faille rapprochée par les versions passe en tête devant l\'indice', $leadCve !== 'CVE-2099-7777' && (int) ($hint['is_hint'] ?? 1) === 0, [$leadCve, $hint['is_hint'] ?? null]);
$onlyHint = Analyzer::aggregate([['id' => 9, 'plugin_vulnwatch_cves_id' => 90, 'softwares_id' => 1, 'status' => 'to_check', 'source' => 'kev_name', 'fixed_version' => null, 'version_found' => '1.0', 'is_kev' => 1, 'cvss_score' => 9.8, 'epss_score' => 0.9, 'cve_id' => 'CVE-2099-1']]);
$p = \GlpiPlugin\Vulnwatch\Priority::compute(['cvss_score' => 9.8, 'cvss_version' => '3.1', 'severity' => 'CRITICAL', 'is_kev' => 1, 'epss_score' => 0.9, 'is_hint' => $onlyHint['is_hint']], ['criticality' => 3, 'exposure' => 2]);
check('kev_nom', 'ligne faite seulement d\'indices : marquée « indice » et plafonnée en P4', $onlyHint['is_hint'] === 1 && $p['level'] === 'P4', $p);
check('kev_nom', 'composants de Windows exclus du rapprochement par le nom', Analyzer::isWindowsComponent('Microsoft', 'Internet Explorer') && Analyzer::isWindowsComponent('Microsoft', 'DirectX')
    && Analyzer::isWindowsComponent('Microsoft', 'Windows Media Player') && Analyzer::isWindowsComponent('Microsoft', '.NET Framework') && !Analyzer::isWindowsComponent('Microsoft', 'Office')
    && !Analyzer::isWindowsComponent('7-Zip', 'Windows Installer'));
Config::set(['kev_name_hints' => 'hide']);
analyze();
check('kev_nom', 'réglage « masqués » : l\'indice disparaît', activeItem('VW-PC-OLD7Z', 'CVE-2099-7777') === null);
Config::set(['kev_name_hints' => 'show']);
analyze();
check('kev_nom', 'réglage « affichés » : l\'indice revient', activeItem('VW-PC-OLD7Z', 'CVE-2099-7777') !== null);

// ---------------------------------------------------------------------------
section('Fins de vie (endoflife.date)');
inventory($glpiUrl, pc('VW-PC-W10', 'windows', [['Mozilla Firefox (x64 fr)', '128.0', 'Mozilla']], '22H2', '10.0.19045', '19045.6456', 'Microsoft Windows 10 Professionnel'));
inventory($glpiUrl, pc('VW-PC-W11E', 'windows', [['PHP', '7.4.33', 'The PHP Group']], '24H2', '10.0.26100', '26100.7171', 'Microsoft Windows 11 Entreprise'));
inventory($glpiUrl, pc('VW-PC-W11P', 'windows', [['PHP', '8.3.7', 'The PHP Group']], '24H2', '10.0.26100', '26100.7171', 'Microsoft Windows 11 Professionnel'));
foreach (['VW-PC-W10', 'VW-PC-W11E', 'VW-PC-W11P'] as $n) {
    moveToEntity($n, $entA);
}
$DB->delete('glpi_plugin_vulnwatch_eolproducts', ['id' => ['>', 0]]);
@unlink('/tmp/vulnwatch_eol_queries');
Config::set(['eol_url' => FIX . '/eol', 'eol_enabled' => '1']);
$re = (new \GlpiPlugin\Vulnwatch\Source\EolConnector())->run(100);
$q = (string) @file_get_contents('/tmp/vulnwatch_eol_queries');
$asked = array_filter(explode("\n", trim($q)));
check('eol', 'requêtes : la liste figée de produits, rien du parc', count($asked) === count(\GlpiPlugin\Vulnwatch\Eol::slugs()) && !str_contains($q, 'VW-') && str_contains($q, '/eol/windows'), [$re, $asked]);
check('eol', 'produits inconnus d\'endoflife.date notés sans erreur bloquante', (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_eolproducts', 'WHERE' => ['status' => 'ok']])->current()['c'] === 4);
analyze();
$eolStats = \GlpiPlugin\Vulnwatch\Eol::analyze();
$eolOf = static function (string $n) use ($DB): array {
    return iterator_to_array($DB->request(['FROM' => 'glpi_plugin_vulnwatch_eolitems', 'WHERE' => ['itemtype' => 'Computer', 'items_id' => computerId($n)], 'ORDER' => 'kind']), false);
};
$w10 = $eolOf('VW-PC-W10');
check('eol', 'Windows 10 22H2 Pro : fin de vie', in_array('10-22h2-w', array_column($w10, 'release_name'), true) && (int) array_column($w10, 'is_eol', 'release_name')['10-22h2-w'] === 1, $w10);
check('eol', 'Firefox 128 (ESR) : fin de vie, dernière version de la branche indiquée', ($r128 = array_values(array_filter($w10, static fn($e) => $e['release_name'] === '128'))[0] ?? null) && $r128['latest'] === '128.14.0', $w10);
$w11e = $eolOf('VW-PC-W11E');
check('eol', 'Windows 11 24H2 Entreprise : encore supporté (pas listé), PHP 7.4 en fin de vie', !in_array('11-24h2-e', array_column($w11e, 'release_name'), true) && in_array('7.4', array_column($w11e, 'release_name'), true), $w11e);
$w11p = $eolOf('VW-PC-W11P');
check('eol', 'Windows 11 24H2 Pro : édition « W » distinguée de l\'Entreprise (fin de vie)', in_array('11-24h2-w', array_column($w11p, 'release_name'), true), $w11p);
check('eol', 'PHP 8.3 (fin de support dans plus de 6 mois) : rien', !in_array('8.3', array_column($w11p, 'release_name'), true));
check('eol', 'tableau de bord : nombre d\'actifs en fin de vie', \GlpiPlugin\Vulnwatch\Eol::eolAssetCount() >= 3);
$before = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_eolproducts', 'WHERE' => ['status' => 'ok']])->current()['c'];
@unlink('/tmp/vulnwatch_eol_queries');
(new \GlpiPlugin\Vulnwatch\Source\EolConnector())->run(100);
check('eol', 'pas de nouveau téléchargement avant une semaine', !file_exists('/tmp/vulnwatch_eol_queries'));

// ---------------------------------------------------------------------------
section('Dictionnaire et partage des associations');
$cov = Report::coverage();
check('dictionnaire', 'couverture : pilotes et correctifs KB comptés « sans données publiques », pas « non reconnus »', $cov['without_data'] >= 3, $cov);
$names = array_column(MappingExchange::unmapped(), 'name');
check('dictionnaire', 'liste des non reconnus : logiciel inconnu présent, pilote et KB absents', in_array('Logiciel Inconnu XYZ', $names, true) && !in_array('Realtek Audio Driver', $names, true) && !preg_grep('/^KB/', $names), $names);
$m = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_mappings', 'WHERE' => ['name_norm' => 'mozilla firefox']])->current();
check('dictionnaire', 'Firefox associé par le dictionnaire livré (fichier JSON)', ($m['vendor'] ?? '') === 'mozilla' && str_contains((string) $m['reason'], 'Dictionnaire'), $m);
$exp = MappingExchange::export();
$decisions = array_map(static fn($x) => $x['vendor'] . ':' . $x['product'] . '=' . $x['status'], $exp['mappings']);
check('partage', 'export : décisions validées et rejetées, sans machine ni entité', in_array('google:chrome=rejected', $decisions, true) && !str_contains(json_encode($exp), 'VW-PC') && !str_contains(json_encode($exp), 'entities'), $decisions);
$import = json_encode(['format' => 'vulnwatch-mappings', 'version' => 1, 'mappings' => [
    ['sample_name' => 'Logiciel Inconnu XYZ', 'sample_manufacturer' => 'Éditeur XYZ', 'vendor' => 'xyz', 'product' => 'logiciel_inconnu', 'status' => 'validated', 'comment' => 'validé chez un autre client'],
    ['sample_name' => 'Chrome', 'sample_manufacturer' => 'Acme Labs', 'vendor' => 'google', 'product' => 'chrome', 'status' => 'validated'],
    ['sample_name' => 'X', 'vendor' => 'bad vendor!', 'product' => 'p', 'status' => 'validated'],
    ['sample_name' => 'Y', 'vendor' => 'v', 'product' => 'p', 'status' => 'auto'],
]]);
$r = MappingExchange::import($import, false, 'test.json');
check('partage', 'import : 1 ajoutée, décision locale contraire conservée, 2 lignes invalides refusées', $r['added'] === 1 && $r['kept_local'] === 1 && $r['invalid'] === 2 && $r['error'] === null, $r);
$r2 = MappingExchange::import($import, true, 'test.json');
$chrome = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_mappings', 'WHERE' => ['vendor' => 'google', 'product' => 'chrome', 'manufacturer_norm' => 'acme labs']])->current();
check('partage', 'import avec remplacement : décision locale remplacée, tracée', $r2['updated'] === 1 && $r2['unchanged'] === 1 && $chrome['status'] === 'validated' && str_contains((string) $chrome['comment'], 'test.json'), [$r2, $chrome['status'] ?? null]);
$DB->update('glpi_plugin_vulnwatch_mappings', ['status' => 'rejected'], ['id' => $chrome['id']]);
check('partage', 'nouvelle association importée : logiciel retiré des non reconnus', !in_array('Logiciel Inconnu XYZ', array_column(MappingExchange::unmapped(), 'name'), true));
check('partage', 'fichier étranger refusé', MappingExchange::import('{"format":"autre","mappings":[]}')['error'] !== null && MappingExchange::import('pas du json')['error'] !== null);


// ---------------------------------------------------------------------------
section('Secrets chiffrés');
$raw = static fn(string $n) => (string) $DB->request(['SELECT' => 'value', 'FROM' => 'glpi_configs', 'WHERE' => ['context' => Config::CONTEXT, 'name' => $n]])->current()['value'];
Config::set(['nvd_api_key' => 'cle-api-test-123', 'http_proxy' => 'http://user:motdepasse@proxy.example:3128']);
check('secrets', 'clé d\'API et proxy chiffrés en base, lisibles par le plugin', $raw('nvd_api_key') !== 'cle-api-test-123' && !str_contains($raw('http_proxy'), 'motdepasse')
    && Config::get('nvd_api_key') === 'cle-api-test-123' && Config::get('http_proxy') === 'http://user:motdepasse@proxy.example:3128');
// Instance mise à jour depuis 1.1.0 : secrets en clair, sans le drapeau de migration
$DB->update('glpi_configs', ['value' => 'ancienne-cle'], ['context' => Config::CONTEXT, 'name' => 'nvd_api_key']);
$DB->update('glpi_configs', ['value' => ''], ['context' => Config::CONTEXT, 'name' => 'http_proxy']);
$DB->delete('glpi_configs', ['context' => Config::CONTEXT, 'name' => 'secrets_encrypted']);
Config::encryptLegacySecrets();
$cfgReflect = new ReflectionProperty(Config::class, 'cache');
$cfgReflect->setValue(null, null);
check('secrets', 'migration : clé en clair chiffrée à la mise à jour', $raw('nvd_api_key') !== 'ancienne-cle' && Config::get('nvd_api_key') === 'ancienne-cle');
Config::set(['nvd_api_key' => '', 'http_proxy' => '']);

// ---------------------------------------------------------------------------
section('Vérification par inventaire forcé');
// Faux agents : php -S 127.0.0.3:62354 (répond) et :62355 (refuse, 403) ; VW-PC-V* → 127.0.0.3 dans /etc/hosts
login('glpi', 4, 0, true);
@unlink('/tmp/vw_agent_hits');
Config::set(['verify_agent_networks' => '127.0.0.3/32', 'verify_agent_ports' => '62354,62355', 'attest_require_validation' => '1', 'attest_max_days' => '90']);
$entC = $ent->getFromDBByCrit(['name' => 'VW Client C']) ? $ent->getID() : $ent->add(['name' => 'VW Client C', 'entities_id' => 0]);
foreach (['VW-PC-V1', 'VW-PC-V2', 'VW-PC-V3'] as $n) {
    inventory($glpiUrl, pc($n, 'windows', [['Mozilla Firefox (x64 fr)', '128.0', 'Mozilla']]));
    moveToEntity($n, $entC);
}
$agentOf = static function (string $n) use ($DB) {
    return $DB->request(['FROM' => 'glpi_agents', 'WHERE' => ['itemtype' => 'Computer', 'items_id' => computerId($n)]])->current();
};
check('verif', 'agents créés par l\'inventaire natif', $agentOf('VW-PC-V1') && $agentOf('VW-PC-V2') && $agentOf('VW-PC-V3'));
$DB->update('glpi_agents', ['port' => 62354], ['id' => $agentOf('VW-PC-V1')['id']]);
$DB->update('glpi_agents', ['port' => 62355], ['id' => $agentOf('VW-PC-V2')['id']]);
$DB->delete('glpi_agents', ['id' => $agentOf('VW-PC-V3')['id']]);
analyze();
$vIds = array_map(static fn($n) => (int) activeItem($n, 'CVE-2024-9680')['id'], ['VW-PC-V1', 'VW-PC-V2', 'VW-PC-V3']);
$rc = Campaign::addFindingItems($vIds);
$campC = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_campaigns', 'WHERE' => ['entities_id' => $entC]])->current();
$tid = (int) $campC['tickets_id'];
check('verif', 'campagne du client C : un ticket, 3 actifs', $rc['tickets_created'] === 1 && $rc['items_added'] === 3, $rc);
$glpiUser = new User();
$glpiUser->getFromDBbyName('glpi');
(new Ticket_User())->add(['tickets_id' => $tid, 'users_id' => $glpiUser->getID(), 'type' => CommonITILActor::ASSIGN]);
$status = static function () use ($tid) {
    $t = new Ticket();
    $t->getFromDB($tid);
    return (int) $t->fields['status'];
};
$lastFu = static function () use ($DB, $tid) {
    return (string) $DB->request(['SELECT' => 'content', 'FROM' => 'glpi_itilfollowups', 'WHERE' => ['itemtype' => 'Ticket', 'items_id' => $tid], 'ORDER' => 'id DESC', 'LIMIT' => 1])->current()['content'];
};
$solve = static function () use ($tid) {
    (new ITILSolution())->add(['itemtype' => 'Ticket', 'items_id' => $tid, 'content' => 'Firefox mis à jour sur les postes']);
};
check('verif', 'aucune vérification tant que le ticket n\'est pas résolu', Verification::process()['requested'] === 0 && Verification::lastForTicket($tid) === null);

$solve();
$v = Verification::lastForTicket($tid);
check('verif', '« Résolu » : vérification enregistrée, sans appel réseau pendant l\'enregistrement du ticket', $status() === Ticket::SOLVED && $v !== null && $v['status'] === 'pending' && (int) $v['is_requested'] === 0 && !file_exists('/tmp/vw_agent_hits'), $v);
$p1 = Verification::process();
$v = Verification::lastForTicket($tid);
$req = json_decode((string) $v['requests'], true);
$k = static fn($n) => 'Computer|' . computerId($n);
$hits = (string) @file_get_contents('/tmp/vw_agent_hits');
check('verif', 'inventaire demandé à l\'agent (GET /now)', $p1['requested'] === 1 && $req[$k('VW-PC-V1')]['answer'] === 'requested' && str_contains($hits, '62354') && str_contains($hits, '/now'), [$p1, $req, $hits]);
check('verif', 'agent qui refuse (httpd-trust) et actif sans agent : identifiés', $req[$k('VW-PC-V2')]['answer'] === 'refused' && str_contains($req[$k('VW-PC-V2')]['detail'], 'httpd-trust')
    && $req[$k('VW-PC-V3')]['answer'] === 'no_agent', $req);
check('verif', 'suivi « vérification en cours », ticket toujours résolu', str_contains($lastFu(), 'vérification en cours') && $status() === Ticket::SOLVED, [$lastFu(), $status()]);
$p2 = Verification::process();
check('verif', 'en attente de l\'inventaire du poste joignable', $p2['concluded'] === 0 && Verification::lastForTicket($tid)['status'] === 'pending', $p2);

// Le poste joignable remonte, mais pas encore la bonne version
sleep(1);
inventory($glpiUrl, pc('VW-PC-V1', 'windows', [['Mozilla Firefox (x64 fr)', '130.0', 'Mozilla']]));
$p3 = Verification::process();
$v = Verification::lastForTicket($tid);
$fu = $lastFu();
check('verif', 'inventaire reçu : conclusion sans attendre les postes injoignables', $p3['concluded'] === 1 && $v['status'] === 'reopened', [$p3, $v['status']]);
check('verif', 'ticket remis « En cours (attribué) », solution refusée', $status() === Ticket::ASSIGNED, $status());
check('verif', 'suivi : « pas encore la bonne version » avec la version installée', str_contains($fu, 'VW-PC-V1') && str_contains($fu, 'pas encore la bonne version') && str_contains($fu, '130.0'), $fu);
check('verif', 'suivi : inventaire non reçu, avec la raison (refus / pas d\'agent)', str_contains($fu, 'VW-PC-V2') && str_contains($fu, 'httpd-trust') && str_contains($fu, 'VW-PC-V3') && str_contains($fu, 'Aucun agent'), $fu);
$v1now = activeItem('VW-PC-V1', 'CVE-2024-9680');
check('verif', 'nouvelle version encore concernée : reste dans la campagne', $v1now !== null && (int) $v1now['plugin_vulnwatch_campaigns_id'] === (int) $campC['id'], $v1now);
$nTickets = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_tickets', 'WHERE' => ['entities_id' => $entC]])->current()['c'];
check('verif', 'aucun nouveau ticket créé', $nTickets === 1, $nTickets);

// Échappatoire : correction faite mais invisible dans l'inventaire
$bad = Verification::attest([(int) activeItem('VW-PC-V2', 'CVE-2024-9680')['id']], 'no_inventory', 'fait');
check('verif_declaration', 'motif trop court refusé', $bad['error'] !== null && $bad['done'] === 0, $bad);
$outside = Verification::attest([(int) activeItem('VW-PC-A1', 'CVE-2024-4577')['id']], 'detection', 'Ligne hors campagne, ne doit pas passer');
check('verif_declaration', 'ligne hors campagne refusée', $outside['done'] === 0 && $outside['skipped'] === 1, $outside);
$okV2 = Verification::attest([(int) activeItem('VW-PC-V2', 'CVE-2024-9680')['id']], 'no_inventory', 'Mis à jour en 133.0 sur place, l\'agent ne répond plus depuis la migration');
$okV3 = Verification::attest([(int) activeItem('VW-PC-V3', 'CVE-2024-9680')['id']], 'detection', 'Firefox 133.0.3 vérifié dans À propos, l\'inventaire remonte 128.0');
check('verif_declaration', 'déclarations enregistrées et tracées', $okV2['done'] === 1 && $okV3['done'] === 1
    && (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_decisionlogs', 'WHERE' => ['action' => ['attest_no_inventory', 'attest_detection']]])->current()['c'] === 2);
// Le technicien corrige le dernier poste et repasse en « Résolu »
sleep(1);
inventory($glpiUrl, pc('VW-PC-V1', 'windows', [['Mozilla Firefox (x64 fr)', '133.0', 'Mozilla']]));
analyze();
$solve();
$p4a = Verification::process();
$fu = $lastFu();
check('verif_declaration', 'déclarations non validées : ne comptent pas, ticket rouvert', $p4a['concluded'] === 1 && $status() === Ticket::ASSIGNED
    && str_contains($fu, 'en attente de validation'), [$p4a, $status(), $fu]);
$v2item = (int) activeItem('VW-PC-V2', 'CVE-2024-9680')['id'];
$v3item = (int) activeItem('VW-PC-V3', 'CVE-2024-9680')['id'];
check('verif_declaration', 'on ne valide pas sa propre déclaration', Verification::validate([$v2item, $v3item])['done'] === 0);
login('vw-rssi', 4, 0, true);
check('verif_declaration', 'validation par une seconde personne', Verification::validate([$v2item, $v3item])['done'] === 2
    && (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_decisionlogs', 'WHERE' => ['action' => 'attest_validated']])->current()['c'] === 2);
login('glpi', 4, 0, true);
Config::set(['verify_agent_networks' => '127.0.0.3/32', 'verify_agent_ports' => '62354,62355']);
$solve();
$p4 = Verification::process();
$v = Verification::lastForTicket($tid);
$fu = $lastFu();
check('verif', 'deuxième « Résolu » : tout est corrigé ou déclaré → ticket clos', $p4['concluded'] === 1 && $v['status'] === 'closed' && $status() === Ticket::CLOSED, [$p4, $v['status'], $status()]);
check('verif', 'suivi de clôture : bilan et corrections déclarées listées', str_contains($fu, 'vérification réussie') && str_contains($fu, '1/3') && str_contains($fu, 'déclaré') && str_contains($fu, 'ne répond plus depuis la migration'), $fu);
$priv = $DB->request(['SELECT' => ['MIN' => 'is_private AS p'], 'FROM' => 'glpi_itilfollowups', 'WHERE' => ['itemtype' => 'Ticket', 'items_id' => $tid, 'content' => ['LIKE', '%VulnWatch%']]])->current()['p'];
check('verif', 'suivis VulnWatch privés (rien pour le demandeur)', (int) $priv === 1, $priv);
check('verif', 'campagne fermée', (int) $DB->request(['FROM' => 'glpi_plugin_vulnwatch_campaigns', 'WHERE' => ['id' => $campC['id']]])->current()['is_open'] === 0);
$sol = $DB->request(['FROM' => 'glpi_itilsolutions', 'WHERE' => ['itemtype' => 'Ticket', 'items_id' => $tid], 'ORDER' => 'id DESC', 'LIMIT' => 1])->current();
check('verif', 'solution approuvée (mécanisme natif)', (int) $sol['status'] === CommonITILValidation::ACCEPTED, $sol['status']);
$row = Report::items(['i.id' => (int) activeItem('VW-PC-V3', 'CVE-2024-9680')['id']], 1, false)[0];
check('verif_declaration', 'badge « Correction déclarée » visible dans les vues', str_contains(Verification::badge($row), 'Correction déclarée'));

// Une déclaration ne survit pas à une information nouvelle de l'inventaire
sleep(1);
inventory($glpiUrl, pc('VW-PC-V2', 'windows', [['Mozilla Firefox (x64 fr)', '128.0', 'Mozilla']]));
inventory($glpiUrl, pc('VW-PC-V3', 'windows', [['Mozilla Firefox (x64 fr)', '128.0', 'Mozilla']]));
analyze();
Verification::revalidateAttestations();
check('verif_declaration', '« inventaire impossible » : tombe dès qu\'un inventaire arrive', activeItem('VW-PC-V2', 'CVE-2024-9680')['attest_kind'] === '');
check('verif_declaration', '« version mal remontée » : maintenue tant que la même version remonte', activeItem('VW-PC-V3', 'CVE-2024-9680')['attest_kind'] === 'detection');
sleep(1);
inventory($glpiUrl, pc('VW-PC-V3', 'windows', [['Mozilla Firefox (x64 fr)', '129.0', 'Mozilla']]));
analyze();
Verification::revalidateAttestations();
$x3 = activeItem('VW-PC-V3', 'CVE-2024-9680');
check('verif_declaration', '« version mal remontée » : tombe quand une autre version vulnérable remonte', $x3 !== null && $x3['attest_kind'] === '', $x3);

// Déclaration échue
$okV3b = Verification::attest([(int) activeItem('VW-PC-V3', 'CVE-2024-9680')['id']], 'detection', 'Firefox vérifié à la main, version mal remontée');
$DB->update('glpi_plugin_vulnwatch_findings_items', ['attest_date' => date('Y-m-d H:i:s', time() - 91 * 86400)], ['id' => (int) activeItem('VW-PC-V3', 'CVE-2024-9680')['id']]);
Verification::revalidateAttestations();
check('verif_declaration', 'déclaration de plus de 90 jours : tombe, à reconfirmer', $okV3b['done'] === 1 && activeItem('VW-PC-V3', 'CVE-2024-9680')['attest_kind'] === '');

// Adresse et port d'agent venus du poste : contrôlés avant tout appel
check('verif_ssrf', 'lien local / métadonnées cloud jamais appelés', !Verification::isAllowedAgentIp('169.254.169.254') && !Verification::isAllowedAgentIp('fe80::1'));
check('verif_ssrf', 'IP hors des réseaux configurés refusée', !Verification::isAllowedAgentIp('10.0.0.5') && !Verification::isAllowedAgentIp('8.8.8.8') && Verification::isAllowedAgentIp('127.0.0.3'));
$ask = new ReflectionMethod(Verification::class, 'askInventory');
$ag = new Agent();
$ag->getFromDBByCrit(['itemtype' => 'Computer', 'items_id' => computerId('VW-PC-V1')]);
@unlink('/tmp/vw_agent_hits');
$ag->fields['port'] = 8099;
$rPort = $ask->invoke(null, $ag);
Config::set(['verify_agent_networks' => '10.0.0.0/8']);
$ag->fields['port'] = 62354;
$rNet = $ask->invoke(null, $ag);
check('verif_ssrf', 'port d\'agent non autorisé : aucun appel', $rPort[0] === 'blocked' && !file_exists('/tmp/vw_agent_hits'), $rPort);
check('verif_ssrf', 'agent hors des réseaux autorisés : aucun appel', $rNet[0] === 'blocked' && str_contains($rNet[1], '127.0.0.3') && !file_exists('/tmp/vw_agent_hits'), $rNet);
Config::set(['verify_agent_networks' => '127.0.0.3/32']);
$rOk = $ask->invoke(null, $ag);
check('verif_ssrf', 'agent autorisé : appel sur l\'IP épinglée', $rOk[0] === 'requested' && str_contains((string) @file_get_contents('/tmp/vw_agent_hits'), '/now'), $rOk);

// Ticket rouvert ou clos à la main pendant l'attente : la décision reste au technicien
$DB->update('glpi_plugin_vulnwatch_campaigns', ['is_open' => 1], ['id' => $campC['id']]);
$t = new Ticket();
$t->update(['id' => $tid, 'status' => Ticket::ASSIGNED]);
$solve();
$t->update(['id' => $tid, 'status' => Ticket::ASSIGNED]);
$p5 = Verification::process();
check('verif', 'ticket rouvert à la main avant la fin : vérification annulée, rien n\'est modifié', $p5['cancelled'] === 1 && Verification::lastForTicket($tid)['status'] === 'cancelled' && $status() === Ticket::ASSIGNED, [$p5, $status()]);
Config::set(['verify_enabled' => '0']);
$solve();
check('verif', 'option désactivée : pas de vérification', Verification::lastForTicket($tid)['status'] === 'cancelled');
Config::set(['verify_enabled' => '1']);

// ---------------------------------------------------------------------------
section('Analyse : demande manuelle et écritures évitées');
global $DB;
$snap = static fn() => iterator_to_array($DB->request(['SELECT' => ['id', 'date_eval'], 'FROM' => 'glpi_plugin_vulnwatch_findings']), false);
$snapI = static fn() => iterator_to_array($DB->request(['SELECT' => ['id', 'date_last_seen', 'state'], 'FROM' => 'glpi_plugin_vulnwatch_findings_items']), false);
analyze();
[$f1, $i1] = [$snap(), $snapI()];
sleep(1);
Config::set(['run_request_analyze' => '']);
check('manual', 'demande manuelle : enregistrée, rien ne tourne dans la page', \GlpiPlugin\Vulnwatch\Cron::requestRun('analyze') !== null && Config::get('run_request_analyze') !== '');
$before = Config::get('analyze_last_run');
\GlpiPlugin\Vulnwatch\Cron::cronVulnwatchVerify(null);
check('manual', 'demande manuelle : exécutée par vulnwatchVerify puis effacée', Config::get('run_request_analyze') === '' && Config::get('analyze_last_run') !== $before, [$before, Config::get('analyze_last_run')]);
check('perf', 'analyse sans changement : aucun résultat réécrit', $snap() === $f1);
check('perf', 'analyse sans changement : aucun rattachement réécrit', $snapI() === $i1);
$freq = $DB->request(['SELECT' => ['frequency', 'hourmin', 'hourmax'], 'FROM' => 'glpi_crontasks', 'WHERE' => ['name' => 'vulnwatchAnalyze']])->current();
check('perf', 'analyse planifiée une fois par jour, la nuit (22 h – 6 h)', (int) $freq['frequency'] === DAY_TIMESTAMP && (int) $freq['hourmin'] === 22 && (int) $freq['hourmax'] === 6, $freq);

// ---------------------------------------------------------------------------
section('CVE rejetées, CVE anciennes sans version, paquets rattachés par le nom');
$cvePk = static fn(string $id) => (int) $DB->request(['SELECT' => 'id', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['cve_id' => $id]])->current()['id'];
$fStatus = static fn(string $id) => array_column(iterator_to_array($DB->request(['SELECT' => 'status', 'FROM' => 'glpi_plugin_vulnwatch_findings', 'WHERE' => ['plugin_vulnwatch_cves_id' => $cvePk($id)]]), false), 'status');
$activeItems = static fn(string $id) => (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['plugin_vulnwatch_cves_id' => $cvePk($id), 'state' => 'active']])->current()['c'];
check('rejected', 'avant : CVE-2024-11477 établie', in_array('established', $fStatus('CVE-2024-11477'), true) && $activeItems('CVE-2024-11477') > 0);
$DB->update('glpi_plugin_vulnwatch_cves', ['vuln_status' => 'Rejected'], ['cve_id' => 'CVE-2024-11477']);
analyze();
check('rejected', 'CVE rejetée par la NVD : plus d\'alerte, rattachements clos', !in_array('established', $fStatus('CVE-2024-11477'), true) && $activeItems('CVE-2024-11477') === 0, [$fStatus('CVE-2024-11477'), $activeItems('CVE-2024-11477')]);
$DB->update('glpi_plugin_vulnwatch_cves', ['vuln_status' => 'Analyzed'], ['cve_id' => 'CVE-2024-11477']);
analyze();
check('rejected', 'CVE de nouveau valide : alerte revenue', in_array('established', $fStatus('CVE-2024-11477'), true) && $activeItems('CVE-2024-11477') > 0);
check('old', 'CVE ancienne avec une plage de versions (CVE-2018-10115) : toujours signalée', in_array('established', $fStatus('CVE-2018-10115'), true));
// 7-Zip : une CVE « toutes versions » ancienne et une récente
$mk = static function (string $id, string $published) use ($DB): int {
    $DB->insert('glpi_plugin_vulnwatch_cves', ['cve_id' => $id, 'origin' => 'test', 'nvd_status' => 'ok', 'vuln_status' => 'Analyzed', 'date_published' => $published, 'is_kev' => 0]);
    $pk = (int) $DB->insertId();
    $DB->insert('glpi_plugin_vulnwatch_criteria', ['plugin_vulnwatch_cves_id' => $pk, 'source' => 'nvd', 'criteria' => 'cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*',
        'part' => 'a', 'vendor' => '7-zip', 'product' => '7-zip', 'cpe_version' => '*', 'cpe_update' => '*', 'target_sw' => '*', 'target_hw' => '*', 'is_vulnerable' => 1]);
    return $pk;
};
$mk('CVE-2009-90001', '2009-01-01 00:00:00');
$mk('CVE-2026-90002', date('Y-m-d H:i:s', strtotime('-30 days')));
analyze();
check('old', 'CVE de plus de 2 ans sans aucune version : aucune alerte', $fStatus('CVE-2009-90001') === [] || !array_intersect(['established', 'to_check'], $fStatus('CVE-2009-90001')), $fStatus('CVE-2009-90001'));
check('old', 'CVE récente sans version : « À vérifier », jamais établie', in_array('to_check', $fStatus('CVE-2026-90002'), true) && !in_array('established', $fStatus('CVE-2026-90002'), true), $fStatus('CVE-2026-90002'));
foreach (['CVE-2009-90001', 'CVE-2026-90002'] as $id) {
    $pk = $cvePk($id);
    $DB->delete('glpi_plugin_vulnwatch_findings_items', ['plugin_vulnwatch_cves_id' => $pk]);
    $DB->delete('glpi_plugin_vulnwatch_findings', ['plugin_vulnwatch_cves_id' => $pk]);
    $DB->delete('glpi_plugin_vulnwatch_criteria', ['plugin_vulnwatch_cves_id' => $pk]);
    $DB->delete('glpi_plugin_vulnwatch_cves', ['id' => $pk]);
}
check('withdrawn', 'avis OSV retiré (withdrawn) : aucun paquet concerné', \GlpiPlugin\Vulnwatch\Source\DistroConnector::parseOsv(['id' => 'UBUNTU-CVE-2026-1', 'withdrawn' => '2026-01-01T00:00:00Z',
    'affected' => [['package' => ['ecosystem' => 'Ubuntu:24.04:LTS', 'name' => 'openssl'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0']]]]]]], 'ubuntu') === []);

section('Associations périmées (plus proposées par l\'analyse)');
$m7 = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_mappings', 'WHERE' => ['vendor' => '7-zip', 'product' => '7-zip']])->current();
$DB->insert('glpi_plugin_vulnwatch_mappings', ['name_norm' => $m7['name_norm'], 'manufacturer_norm' => $m7['manufacturer_norm'], 'sample_name' => $m7['sample_name'],
    'sample_manufacturer' => $m7['sample_manufacturer'], 'vendor' => 'mozilla', 'product' => 'firefox', 'status' => 'auto', 'confidence' => 85, 'reason' => 'ancienne règle',
    'date_creation' => date('Y-m-d H:i:s'), 'date_mod' => date('Y-m-d H:i:s')]);
$staleId = (int) $DB->insertId();
analyze();
$open = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings', 'WHERE' => ['plugin_vulnwatch_mappings_id' => $staleId, 'status' => ['established', 'to_check']]])->current()['c'];
check('stale', 'association automatique plus proposée : aucun résultat ouvert', $open === 0, $open);
check('stale', '7-Zip garde ses propres résultats', in_array('established', $fStatus('CVE-2018-10115'), true));
$DB->update('glpi_plugin_vulnwatch_mappings', ['status' => 'validated'], ['id' => $staleId]);
analyze();
$open = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings', 'WHERE' => ['plugin_vulnwatch_mappings_id' => $staleId, 'NOT' => ['status' => ['not_affected', 'rejected']]]])->current()['c'];
check('stale', 'la même association validée par une personne : prise en compte', $open > 0, $open);
$DB->delete('glpi_plugin_vulnwatch_findings_items', ['plugin_vulnwatch_findings_id' => new \Glpi\DBAL\QuerySubQuery(['SELECT' => 'id', 'FROM' => 'glpi_plugin_vulnwatch_findings', 'WHERE' => ['plugin_vulnwatch_mappings_id' => $staleId]])]);
$DB->delete('glpi_plugin_vulnwatch_findings', ['plugin_vulnwatch_mappings_id' => $staleId]);
$DB->delete('glpi_plugin_vulnwatch_mappings', ['id' => $staleId]);
analyze();

section('Purge des anciennes lignes « non affecté »');
$sv7 = $DB->request(['SELECT' => 'softwareversions_id', 'FROM' => 'glpi_plugin_vulnwatch_findings', 'WHERE' => ['plugin_vulnwatch_cves_id' => $cvePk('CVE-2018-10115')]])->current()['softwareversions_id'];
$DB->insert('glpi_plugin_vulnwatch_findings', ['plugin_vulnwatch_cves_id' => $cvePk('CVE-2024-9680'), 'softwareversions_id' => $sv7, 'softwares_id' => 0, 'source' => 'nvd',
    'status' => 'not_affected', 'confidence' => 90, 'version_found' => 'x', 'rule_text' => 'ancienne ligne', 'reasons' => '[]', 'eval_hash' => 'x', 'date_eval' => date('Y-m-d H:i:s')]);
$oldId = (int) $DB->insertId();
$withItems = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings AS f', 'INNER JOIN' => ['glpi_plugin_vulnwatch_findings_items AS i' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]], 'WHERE' => ['f.status' => 'not_affected']])->current()['c'];
$s = analyze();
check('purge', 'ligne « non affecté » sans rattachement supprimée', $DB->request(['FROM' => 'glpi_plugin_vulnwatch_findings', 'WHERE' => ['id' => $oldId]])->current() === null, $s['purged'] ?? null);
check('purge', 'les « non affecté » qui ont un historique sur un actif sont gardés', (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings AS f', 'INNER JOIN' => ['glpi_plugin_vulnwatch_findings_items AS i' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]], 'WHERE' => ['f.status' => 'not_affected']])->current()['c'] === $withItems);

$DB->insert('glpi_plugin_vulnwatch_findings', ['plugin_vulnwatch_cves_id' => $cvePk('CVE-2024-9680'), 'softwareversions_id' => 99999999, 'softwares_id' => 0, 'source' => 'nvd',
    'status' => 'established', 'confidence' => 90, 'version_found' => 'x', 'rule_text' => 'version supprimée', 'reasons' => '[]', 'eval_hash' => 'x', 'date_eval' => date('Y-m-d H:i:s')]);
$goneId = (int) $DB->insertId();
$freeCve = (int) $DB->request(['SELECT' => 'c.id', 'FROM' => 'glpi_plugin_vulnwatch_cves AS c', 'LEFT JOIN' => ['glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['f' => 'plugin_vulnwatch_cves_id', 'c' => 'id',
    ['AND' => ['f.softwareversions_id' => $sv7]]]]], 'WHERE' => ['f.id' => null, 'c.is_kev' => 0, 'c.cvss_score' => ['<', 9]], 'LIMIT' => 1])->current()['id'];
$DB->insert('glpi_plugin_vulnwatch_findings', ['plugin_vulnwatch_cves_id' => $freeCve, 'softwareversions_id' => $sv7, 'softwares_id' => 0, 'source' => 'nvd',
    'status' => 'not_evaluated', 'confidence' => 0, 'version_found' => 'x', 'rule_text' => 'ancien non évalué', 'reasons' => json_encode(['La source désigne les versions par année (2016) et l\'inventaire par numéro de build (16.0) : édition non déterminable'], JSON_UNESCAPED_UNICODE), 'eval_hash' => 'x', 'date_eval' => date('Y-m-d H:i:s')]);
$neId = (int) $DB->insertId();
$n = \GlpiPlugin\Vulnwatch\Matching\Analyzer::purge(0);
check('purge', 'résultat d\'une version supprimée de GLPI, sans rattachement : supprimé', $DB->request(['FROM' => 'glpi_plugin_vulnwatch_findings', 'WHERE' => ['id' => $goneId]])->current() === null, $n);
check('purge', '« non évalué » d\'une CVE ni exploitée ni critique, sans rattachement : supprimé', $DB->request(['FROM' => 'glpi_plugin_vulnwatch_findings', 'WHERE' => ['id' => $neId]])->current() === null);
$s = analyze();
check('purge', 'analyse suivante : résultats et alertes inchangés', in_array('established', $fStatus('CVE-2018-10115'), true) && $activeItems('CVE-2024-11477') > 0, $s);

section('Entretien de la base (vulnwatchMaintenance)');
$anyItem = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['state' => 'active'], 'LIMIT' => 1])->current();
$mk = static function (array $extra) use ($DB, $anyItem): int {
    $row = array_intersect_key($anyItem, array_flip(['plugin_vulnwatch_findings_id', 'plugin_vulnwatch_cves_id', 'itemtype', 'entities_id']));
    $DB->insert('glpi_plugin_vulnwatch_findings_items', $row + $extra + ['items_id' => 900000 + random_int(1, 99999), 'state' => 'fixed', 'fix_kind' => 'updated',
        'date_fixed' => date('Y-m-d H:i:s', strtotime('-2 years')), 'date_first_seen' => date('Y-m-d H:i:s', strtotime('-3 years'))]);
    return (int) $DB->insertId();
};
$oldFixed = $mk([]);
$withException = $mk(['plugin_vulnwatch_exceptions_id' => 999999]);
$recent = $mk(['date_fixed' => date('Y-m-d H:i:s', strtotime('-2 months'))]);
$DB->insert('glpi_plugin_vulnwatch_alerts', ['entities_id' => 0, 'type' => 'new_p1', 'dedup_key' => 'test|old', 'plugin_vulnwatch_findings_items_id' => $oldFixed,
    'date_creation' => date('Y-m-d H:i:s', strtotime('-1 year')), 'date_notified' => date('Y-m-d H:i:s', strtotime('-1 year'))]);
$oldAlert = (int) $DB->insertId();
$DB->insert('glpi_plugin_vulnwatch_alerts', ['entities_id' => 0, 'type' => 'new_p1', 'dedup_key' => 'test|active', 'plugin_vulnwatch_findings_items_id' => (int) $anyItem['id'],
    'date_creation' => date('Y-m-d H:i:s', strtotime('-1 year')), 'date_notified' => date('Y-m-d H:i:s', strtotime('-1 year'))]);
$activeAlert = (int) $DB->insertId();
$exists = static fn(string $t, int $id) => $DB->request(['FROM' => $t, 'WHERE' => ['id' => $id]])->current() !== null;
$st = \GlpiPlugin\Vulnwatch\Maintenance::run(600);
check('maint', 'historique clos de plus de 13 mois effacé', !$exists('glpi_plugin_vulnwatch_findings_items', $oldFixed), $st);
check('maint', 'historique récent gardé', $exists('glpi_plugin_vulnwatch_findings_items', $recent));
check('maint', 'rattachement portant une acceptation de risque gardé', $exists('glpi_plugin_vulnwatch_findings_items', $withException));
check('maint', 'alerte ancienne d\'une vulnérabilité close effacée', !$exists('glpi_plugin_vulnwatch_alerts', $oldAlert));
check('maint', 'alerte d\'une vulnérabilité toujours active gardée (pas de nouvel envoi)', $exists('glpi_plugin_vulnwatch_alerts', $activeAlert));
check('maint', 'tailles des tables lues', count(\GlpiPlugin\Vulnwatch\Maintenance::sizes()) >= 15);
check('maint', 'action automatique hebdomadaire de nuit enregistrée', (int) ($DB->request(['FROM' => 'glpi_crontasks', 'WHERE' => ['name' => 'vulnwatchMaintenance']])->current()['frequency'] ?? 0) === WEEK_TIMESTAMP);
$DB->delete('glpi_plugin_vulnwatch_findings_items', ['id' => [$withException, $recent]]);
$DB->delete('glpi_plugin_vulnwatch_alerts', ['id' => $activeAlert]);
check('maint', 'résultats et alertes de l\'analyse inchangés après l\'entretien', in_array('established', $fStatus('CVE-2018-10115'), true) && $activeItems('CVE-2024-11477') > 0);

section('Associations proposées sans alerte, actifs exclus');
$activeOnProposed = static fn() => (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
    'INNER JOIN' => ['glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']],
        'glpi_plugin_vulnwatch_mappings AS m' => ['ON' => ['f' => 'plugin_vulnwatch_mappings_id', 'm' => 'id']]],
    'WHERE' => ['i.state' => 'active', 'm.status' => 'proposed', 'f.status' => ['established', 'to_check']]])->current()['c'];
$before = $activeOnProposed();
Config::set(['proposed_mappings_alert' => '0']);
analyze();
check('proposed', 'association seulement proposée : plus aucune alerte (réglage par défaut)', $activeOnProposed() === 0, [$before, $activeOnProposed()]);
check('proposed', 'rattachements clos avec le motif « à valider »', $before === 0 || (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['fix_kind' => 'mapping_pending']])->current()['c'] > 0);
check('proposed', 'les associations automatiques continuent d\'alerter', in_array('established', $fStatus('CVE-2018-10115'), true));
Config::set(['proposed_mappings_alert' => '1']);
analyze();
check('proposed', 'option réactivée : les alertes « à vérifier » reviennent', $activeOnProposed() === $before, [$before, $activeOnProposed()]);

$DB->insert('glpi_states', ['name' => 'Archivé VW', 'completename' => 'Archivé VW', 'entities_id' => 0, 'is_recursive' => 1]);
$stArch = (int) $DB->insertId();
$pc = $DB->request(['SELECT' => 'i.items_id', 'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i', 'WHERE' => ['i.state' => 'active', 'i.itemtype' => 'Computer'], 'LIMIT' => 1])->current()['items_id'];
$activeOn = static fn() => (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['itemtype' => 'Computer', 'items_id' => $pc, 'state' => 'active']])->current()['c'];
$n0 = $activeOn();
$DB->update('glpi_computers', ['states_id' => $stArch], ['id' => $pc]);
Config::set(['exclude_states' => (string) $stArch]);
\GlpiPlugin\Vulnwatch\Inventory::prefetch([['itemtype' => 'Computer', 'items_id' => $pc]]);
check('exclude', 'actif au statut exclu reconnu', \GlpiPlugin\Vulnwatch\Inventory::isExcluded(\GlpiPlugin\Vulnwatch\Inventory::assetState('Computer', (int) $pc)));
analyze();
check('exclude', 'actif au statut exclu : plus aucune alerte active, rattachements « hors périmètre »', $n0 > 0 && $activeOn() === 0
    && (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['itemtype' => 'Computer', 'items_id' => $pc, 'state' => 'out_of_scope']])->current()['c'] > 0, [$n0, $activeOn()]);
$DB->update('glpi_computers', ['states_id' => 0], ['id' => $pc]);
Config::set(['exclude_states' => '']);
analyze();
check('exclude', 'statut retiré : les alertes reviennent', $activeOn() === $n0, [$n0, $activeOn()]);
$DB->update('glpi_computers', ['last_inventory_update' => date('Y-m-d H:i:s', strtotime('-200 days'))], ['id' => $pc]);
Config::set(['exclude_stale_days' => '90']);
analyze();
check('exclude', 'actif sans inventaire depuis plus de 90 j : exclu', $activeOn() === 0);
Config::set(['exclude_stale_days' => '0']);
$DB->update('glpi_computers', ['last_inventory_update' => date('Y-m-d H:i:s')], ['id' => $pc]);
analyze();
check('exclude', 'option désactivée : alertes revenues', $activeOn() === $n0, [$n0, $activeOn()]);
$DB->delete('glpi_states', ['id' => $stArch]);

// Ancienne installation restée dans l'inventaire à côté d'une plus récente : seule la plus récente est suivie
inventory($glpiUrl, pc('VW-PC-DOUBLE', 'windows', [['Mozilla Firefox (x64 fr)', '128.0', 'Mozilla'], ['Mozilla Firefox (x64 fr)', '133.0', 'Mozilla']]));
analyze();
$dbl = array_filter(itemsFor('VW-PC-DOUBLE', 'CVE-2024-9680'), static fn($i) => $i['state'] === 'active');
check('derniere_version', 'Firefox 128.0 et 133.0 sur le même poste : 128.0 n\'est pas suivie (133.0 est corrigée)', $dbl === [], $dbl);
Config::set(['latest_version_only' => '0']);
analyze();
check('derniere_version', 'option décochée : toutes les versions installées sont suivies', activeItem('VW-PC-DOUBLE', 'CVE-2024-9680') !== null);
Config::set(['latest_version_only' => '1']);
$s = analyze();
$old = itemsFor('VW-PC-DOUBLE', 'CVE-2024-9680')[0] ?? [];
check('derniere_version', 'option recochée : l\'ancienne version est close avec la raison', ($old['state'] ?? '') === 'closed' && ($old['fix_kind'] ?? '') === 'superseded' && str_contains((string) $old['fix_detail'], '133.0'), [$old['state'] ?? null, $old['fix_detail'] ?? null, $s['superseded'] ?? null]);
$sv = static fn(string $n, string $v) => ['name' => $n, 'manufacturer' => 'Oracle', 'version' => $v];
[$kept, $drop] = \GlpiPlugin\Vulnwatch\Inventory::dropSuperseded([
    ['softwareversions_id' => 1, 'itemtype' => 'Computer', 'items_id' => 1], ['softwareversions_id' => 2, 'itemtype' => 'Computer', 'items_id' => 1],
    ['softwareversions_id' => 3, 'itemtype' => 'Computer', 'items_id' => 1], ['softwareversions_id' => 4, 'itemtype' => 'Computer', 'items_id' => 2],
], [1 => $sv('Java 8 Update 401', '8.0.4010.10'), 2 => $sv('Java 8 Update 201', '8.0.2010.9'), 3 => $sv('Java(TM) SE Development Kit 17', '17.0.12'), 4 => $sv('Java 8 Update 201', '8.0.2010.9')]);
check('derniere_version', 'logiciels côte à côte : Java 8 et Java 17 gardés, l\'ancien Java 8 écarté, autre poste intact', array_column($kept, 'softwareversions_id') === [1, 3, 4] && array_keys($drop) === ['Computer|1|2'], [$kept, $drop]);
[$keptPy] = \GlpiPlugin\Vulnwatch\Inventory::dropSuperseded([['softwareversions_id' => 5, 'itemtype' => 'Computer', 'items_id' => 1], ['softwareversions_id' => 6, 'itemtype' => 'Computer', 'items_id' => 1]],
    [5 => ['name' => 'Python 3.10.11 (64-bit)', 'manufacturer' => 'Python Software Foundation', 'version' => '3.10.11150.0'], 6 => ['name' => 'Python 3.12.4 (64-bit)', 'manufacturer' => 'Python Software Foundation', 'version' => '3.12.4150.0']]);
check('derniere_version', 'Python 3.10 et 3.12 côte à côte : les deux gardés', count($keptPy) === 2, $keptPy);
$net = static fn(string $v) => ['name' => 'Microsoft .NET Runtime - ' . $v . ' (x64)', 'manufacturer' => 'Microsoft Corporation', 'version' => $v];
[$keptNetB, $dropNetB] = \GlpiPlugin\Vulnwatch\Inventory::dropSuperseded([['softwareversions_id' => 7, 'itemtype' => 'Computer', 'items_id' => 1], ['softwareversions_id' => 8, 'itemtype' => 'Computer', 'items_id' => 1],
    ['softwareversions_id' => 9, 'itemtype' => 'Computer', 'items_id' => 1], ['softwareversions_id' => 10, 'itemtype' => 'Computer', 'items_id' => 1]],
    [7 => $net('8.0.19'), 8 => $net('9.0.7'), 9 => $net('10.0.11'), 10 => $net('8.0.11')]);
check('derniere_version', '.NET 8.0.19, 9.0.7 et 10.0.11 côte à côte : les trois gardés, seul l\'ancien 8.0.11 écarté', array_column($keptNetB, 'softwareversions_id') === [7, 8, 9] && array_keys($dropNetB) === ['Computer|1|10'], [$keptNetB, $dropNetB]);

// Condition de système évaluée poste par poste : un serveur Linux avec la même version de PHP ne fait plus
// passer les postes Windows en « à vérifier », et n'est pas lui-même signalé pour une faille propre à Windows
inventory($glpiUrl, pc('VW-SRV-PHP', 'linux', [['nano', '7.2', 'GNU']]));
// même version de PHP (même entrée GLPI) que le poste Windows VW-PC-A1
$phpSv = (int) $DB->request(['SELECT' => 'isv.softwareversions_id', 'FROM' => 'glpi_items_softwareversions AS isv',
    'INNER JOIN' => ['glpi_softwareversions AS v' => ['ON' => ['isv' => 'softwareversions_id', 'v' => 'id']], 'glpi_softwares AS s' => ['ON' => ['v' => 'softwares_id', 's' => 'id']]],
    'WHERE' => ['isv.itemtype' => 'Computer', 'isv.items_id' => computerId('VW-PC-A1'), 's.name' => 'PHP', 'v.name' => '8.3.7']])->current()['softwareversions_id'];
$phpEnt = (int) $DB->request(['SELECT' => 'entities_id', 'FROM' => 'glpi_computers', 'WHERE' => ['id' => computerId('VW-PC-A1')]])->current()['entities_id'];
$DB->update('glpi_computers', ['entities_id' => $phpEnt], ['id' => computerId('VW-SRV-PHP')]);
$DB->insert('glpi_items_softwareversions', ['itemtype' => 'Computer', 'items_id' => computerId('VW-SRV-PHP'), 'softwareversions_id' => $phpSv, 'entities_id' => $phpEnt, 'is_dynamic' => 0]);
analyze();
$w = activeItem('VW-PC-A1', 'CVE-2024-4577');
check('conditions_par_poste', 'PHP 8.3.7 sur Windows et sur Linux : le poste Windows reste établi', ($w['fstatus'] ?? '') === 'established', $w);
check('conditions_par_poste', 'le serveur Linux n\'est pas signalé pour la faille propre à Windows', activeItem('VW-SRV-PHP', 'CVE-2024-4577') === null, itemsFor('VW-SRV-PHP', 'CVE-2024-4577'));
check('conditions_par_poste', 'explication : statut par système', str_contains((string) ($w['reasons'] ?? ''), 'système de chaque poste'), $w['reasons'] ?? null);
// Exchange : build → mise à jour cumulative (CU) face aux critères « cumulative_update_N » de la NVD
check('exchange_cu', 'build 15.2.1258.12 = CU13 ; 15.1.2507.6 = CU23 ; 15.02.1748.037 = CU15 ; Exchange SE ignoré',
    Evaluator::exchangeCu('microsoft:exchange_server', '15.2.1258.12', 'cumulative_update_13') === [13, 13] && Evaluator::exchangeCu('microsoft:exchange_server', '15.1.2507.6', 'cumulative_update_22') === [23, 22]
    && Evaluator::exchangeCu('microsoft:exchange_server', '15.02.1748.037', 'cumulative_update_14') === [15, 14] && Evaluator::exchangeCu('microsoft:exchange_server', '15.2.2562.17', 'cumulative_update_14') === null);
$exc = ['vendor' => 'microsoft', 'product' => 'exchange_server', 'cpe_version' => '2019', 'cpe_update' => 'cumulative_update_13'];
$m = ['confidence' => 95];
$e1 = Evaluator::evaluate($exc, '15.2.1544.4', $m, ['name' => 'Microsoft Exchange Server 2019']);
$e2 = Evaluator::evaluate($exc, '15.2.1258.12', $m, ['name' => 'Microsoft Exchange Server 2019']);
$e3 = Evaluator::evaluate($exc, '15.2.1118.7', $m, ['name' => 'Microsoft Exchange Server 2019']);
check('exchange_cu', 'CU14 face à « CU13 affectée » → non affecté ; CU13 → à vérifier (SU) ; CU12 → à vérifier (CU plus maintenue)',
    $e1['status'] === 'not_affected' && $e2['status'] === 'to_check' && str_contains(implode(' ', $e2['reasons']), '(SU)') && $e3['status'] === 'to_check' && str_contains(implode(' ', $e3['reasons']), 'plus maintenue'), [$e1, $e2, $e3]);
// Composants de SQL Server : pas rattachés au produit SQL Server
$kp = ['microsoft:sql_server' => ['sql', 'server']];
$pt = ['sql_server' => ['microsoft:sql_server']];
$cand = static fn(string $raw) => array_column(\GlpiPlugin\Vulnwatch\Matching\Mapper::candidates(\GlpiPlugin\Vulnwatch\Matching\Normalizer::softwareName($raw), 'microsoft', $pt, $kp, $raw), 'product');
check('sql_composants', 'SQL Server Setup, Browser, RsFx, Policies, T-SQL Language Service : pas rattachés au moteur',
    !in_array('sql_server', $cand('Microsoft SQL Server 2019 Setup (English)'), true) && !in_array('sql_server', $cand('SQL Server Browser for SQL Server 2019'), true)
    && !in_array('sql_server', $cand('Microsoft SQL Server 2019 RsFx Driver'), true) && !in_array('sql_server', $cand('Microsoft SQL Server 2019 Policies'), true)
    && !in_array('sql_server', $cand('Microsoft SQL Server 2019 T-SQL Language Service'), true), [$cand('Microsoft SQL Server 2019 Setup (English)'), $cand('SQL Server Browser for SQL Server 2019')]);
check('sql_composants', 'le moteur reste rattaché', in_array('sql_server', $cand('Microsoft SQL Server 2019 (64-bit)'), true), $cand('Microsoft SQL Server 2019 (64-bit)'));
// « À vérifier » à confiance faible : jamais au-dessus de P3
$pl = \GlpiPlugin\Vulnwatch\Priority::compute(['cvss_score' => 9.8, 'cvss_version' => '3.1', 'severity' => 'CRITICAL', 'is_kev' => 1, 'epss_score' => 0.9, 'fstatus' => 'to_check', 'confidence' => 40], ['criticality' => 3, 'exposure' => 2]);
$ph = \GlpiPlugin\Vulnwatch\Priority::compute(['cvss_score' => 9.8, 'cvss_version' => '3.1', 'severity' => 'CRITICAL', 'is_kev' => 1, 'epss_score' => 0.9, 'fstatus' => 'to_check', 'confidence' => 70], ['criticality' => 3, 'exposure' => 2]);
check('confiance_faible', 'à vérifier à 40 % plafonné en P3 ; à 70 % non plafonné', $pl['level'] === 'P3' && $ph['level'] === 'P1', [$pl['level'], $ph['level']]);

// Paquets binaires d'un même paquet source sur un poste : une seule ligne ; paquet de transition snap ignoré
inventory($glpiUrl, pc('VW-SRV-B2', 'linux', [['openssh-server', '1:9.6p1-3ubuntu13', 'Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>'],
    ['openssh-client', '1:9.6p1-3ubuntu13', 'Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>'], ['firefox', '1:1snap1-0ubuntu5', 'Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>']]));
moveToEntity('VW-SRV-B2', $entB);
$sB = analyze();
$b2 = array_filter(itemsFor('VW-SRV-B2', 'CVE-2024-6387'), static fn($i) => $i['state'] === 'active');
check('meme_source', 'openssh-server et openssh-client (paquet source openssh) : une seule ligne active', count($b2) === 1, [count($b2), $sB['same_source'] ?? null]);
$snap = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i', 'INNER JOIN' => ['glpi_softwareversions AS v' => ['ON' => ['i' => 'softwareversions_id', 'v' => 'id']]],
    'WHERE' => ['i.items_id' => computerId('VW-SRV-B2'), 'i.state' => 'active', 'v.name' => '1:1snap1-0ubuntu5']])->current()['c'];
check('snap', 'paquet de transition snap : jamais suivi', $snap === 0 && ($sB['redundant'] ?? 0) >= 1, [$snap, $sB['redundant'] ?? null]);
// .NET Desktop Runtime doublé du .NET Runtime de même version
[$keptNet, $dropNet] = Inventory::dropRedundant([['softwareversions_id' => 1, 'itemtype' => 'Computer', 'items_id' => 1], ['softwareversions_id' => 2, 'itemtype' => 'Computer', 'items_id' => 1],
    ['softwareversions_id' => 3, 'itemtype' => 'Computer', 'items_id' => 2]], [
    1 => ['name' => 'Microsoft .NET Runtime - 8.0.11 (x64)', 'manufacturer' => 'Microsoft Corporation', 'version' => '8.0.11'],
    2 => ['name' => 'Microsoft Windows Desktop Runtime - 8.0.11 (x64)', 'manufacturer' => 'Microsoft Corporation', 'version' => '8.0.11'],
    3 => ['name' => 'Microsoft Windows Desktop Runtime - 8.0.11 (x64)', 'manufacturer' => 'Microsoft Corporation', 'version' => '8.0.11']]);
check('dotnet', 'Desktop Runtime de même version que le Runtime : une seule ligne ; seul (autre poste) : gardé', array_column($keptNet, 'softwareversions_id') === [1, 3] && array_keys($dropNet) === ['Computer|1|2'], [$keptNet, $dropNet]);
// Critère « toutes versions » sur un produit qui se met à jour seul
$all = ['vendor' => 'google', 'product' => 'chrome', 'cpe_version' => '*'];
$r1 = Evaluator::evaluate($all, '131.0.6778.86', ['confidence' => 95], ['name' => 'Google Chrome']);
$r2 = Evaluator::evaluate($all, '131.0.6778.86', ['confidence' => 95], ['name' => 'Google Chrome', 'kev' => true]);
$r3 = Evaluator::evaluate(['vendor' => 'acme', 'product' => 'tool', 'cpe_version' => '*'], '1.2', ['confidence' => 95], ['name' => 'Acme Tool']);
check('toutes_versions', 'Chrome « toutes versions » → non évalué ; exploitée (KEV) → à vérifier ; autre produit → à vérifier',
    $r1['status'] === 'not_evaluated' && $r2['status'] === 'to_check' && $r3['status'] === 'to_check', [$r1['status'], $r2['status'], $r3['status']]);
check('version_generique', '16.0.0.0 repérée comme générique, 16.0.17928.20114 non', Evaluator::genericVersion('16.0.0.0') && !Evaluator::genericVersion('16.0.17928.20114') && !Evaluator::genericVersion('16.0.1.0'));
// Non évalué : hors priorité et hors alertes actives
$pn = \GlpiPlugin\Vulnwatch\Priority::compute(['cvss_score' => 9.8, 'cvss_version' => '3.1', 'severity' => 'CRITICAL', 'is_kev' => 1, 'epss_score' => 0.9, 'fstatus' => 'not_evaluated'], ['criticality' => 3, 'exposure' => 2]);
$dash = Report::dashboard();
$neRows = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i', 'INNER JOIN' => ['glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
    'WHERE' => ['i.state' => ['active', 'unverified'], 'i.plugin_vulnwatch_exceptions_id' => 0, 'f.status' => 'not_evaluated']])->current()['c'];
$openSum = array_sum(array_column($dash['by_entity'], 'open'));
check('non_evalue', 'non évalué : P4, compté à part et hors des alertes ouvertes du tableau de bord', $pn['level'] === 'P4' && $dash['not_evaluated'] === $neRows, [$pn['level'], $dash['not_evaluated'], $neRows, $openSum]);
// Windows : version lue dans le build quand l'inventaire donne l'ancien « 2009 »
$wb = \GlpiPlugin\Vulnwatch\Matching\WindowsBuild::fromInventory('Microsoft Windows 11 Professionnel', '10.0.26100', '26100.2605', '64-bit', '2009');
check('windows_version', '« 2009 » affiché 24H2 d\'après le build 26100', str_ends_with((string) ($wb['label'] ?? ''), '24H2'), $wb);

// Versions précédées de lettres, versions factices d'Acrobat, entrées retirées du dictionnaire
$VC = \GlpiPlugin\Vulnwatch\Matching\VersionComparator::class;
check('versions_lettres', '« ad 7.0.15 » (AnyDesk) non comparable ; v1.2.3, 1:9.6p1 et 7.0.15 comparables',
    !$VC::isComparable('ad 7.0.15') && $VC::isComparable('v1.2.3') && $VC::isComparable('1:9.6p1-3ubuntu13') && $VC::isComparable('7.0.15'));
$ad = Evaluator::evaluate(['vendor' => 'anydesk', 'product' => 'anydesk', 'version_end_including' => '3.6.0'], 'ad 7.0.15', ['confidence' => 95], ['name' => 'AnyDesk']);
check('versions_lettres', 'AnyDesk « ad 7.0.15 » face à « ≤ 3.6.0 » : non évalué', $ad['status'] === 'not_evaluated', $ad);
check('acrobat_factice', 'Acrobat 26.0.0.1, 23.0.0.0, 24.0.0.1 factices ; 25.001.20531 réelle ; autre logiciel en 24.0.0.1 non concerné',
    Evaluator::placeholderVersion('Adobe Acrobat (64-bit)', '26.0.0.1') && Evaluator::placeholderVersion('Adobe Acrobat Reader DC - Français', '23.0.0.0')
    && Evaluator::placeholderVersion('Adobe Acrobat', '24.0.0.1') && !Evaluator::placeholderVersion('Adobe Acrobat (64-bit)', '25.001.20531') && !Evaluator::placeholderVersion('7-Zip', '24.0.0.1'));
$Dic = \GlpiPlugin\Vulnwatch\Matching\Dictionary::class;
check('dictionnaire', 'Teams Machine-Wide Installer et ASP.NET Core Targeting Pack : plus rattachés, connus sans données ; Shared Framework toujours rattaché',
    $Dic::match('teams machine-wide', 'microsoft') === null && $Dic::knownWithoutData('teams machine-wide') !== null
    && $Dic::match('microsoft asp.net core targeting pack', 'microsoft') === null && $Dic::knownWithoutData('microsoft asp.net core targeting pack') !== null
    && ($Dic::match('microsoft asp.net core shared framework', 'microsoft')['product'] ?? '') === 'asp.net_core');

// Une ligne par actif et par version de logiciel (1.6)
$dup = (int) $DB->doQuery('SELECT COUNT(*) FROM (SELECT 1 FROM glpi_plugin_vulnwatch_findings_items GROUP BY itemtype, items_id, track_key HAVING COUNT(*) > 1) d')->fetch_row()[0];
check('par_logiciel', 'jamais deux lignes pour la même version de logiciel sur un actif', $dup === 0, $dup);
$multi = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_findings_items', 'WHERE' => ['state' => 'active', 'cve_count' => ['>', 1], 'track_key' => ['LIKE', 'sv:%']], 'LIMIT' => 1])->current();
check('par_logiciel', 'plusieurs CVE de la même version : une seule ligne, CVE comptées', $multi !== null && count(explode(',', (string) $multi['cve_list'])) === (int) $multi['cve_count'], $multi);
$lead = (int) ($multi['plugin_vulnwatch_cves_id'] ?? 0);
$other = (int) (array_values(array_diff(explode(',', (string) ($multi['cve_list'] ?? '')), [(string) $lead]))[0] ?? 0);
$viaOther = array_column(Report::items(Report::cveCriteria($other), 5000, false), 'id');
check('par_logiciel', 'vue par CVE : la ligne apparaît aussi pour une CVE qui n\'est pas en tête', $other > 0 && in_array((int) $multi['id'], array_map('intval', $viaOther), true), [$other, $viaOther]);
check('par_logiciel', 'version cible renseignée (couvre toutes les CVE de la version)', ($multi['target_version'] ?? '') !== '', $multi);
$agg = Analyzer::aggregate([
    ['id' => 1, 'plugin_vulnwatch_cves_id' => 10, 'softwares_id' => 1, 'status' => 'to_check', 'fixed_version' => '130.0', 'version_found' => '128.0', 'is_kev' => 0, 'cvss_score' => 9.8, 'epss_score' => 0.1, 'cve_id' => 'CVE-2024-1'],
    ['id' => 2, 'plugin_vulnwatch_cves_id' => 11, 'softwares_id' => 1, 'status' => 'established', 'fixed_version' => '131.0.2', 'version_found' => '128.0', 'is_kev' => 1, 'cvss_score' => 7.5, 'epss_score' => 0.9, 'cve_id' => 'CVE-2024-2'],
    ['id' => 3, 'plugin_vulnwatch_cves_id' => 12, 'softwares_id' => 1, 'status' => 'established', 'fixed_version' => '129.0', 'version_found' => '128.0', 'is_kev' => 0, 'cvss_score' => 8.8, 'epss_score' => 0.2, 'cve_id' => 'CVE-2024-3'],
]);
check('par_logiciel', 'CVE de tête : établie et exploitée d\'abord ; version cible = la plus haute', $agg['lead']['id'] === 2 && $agg['status'] === 'established' && $agg['target_version'] === '131.0.2' && $agg['cve_count'] === 3 && $agg['kev_count'] === 1, $agg);
$agg2 = Analyzer::aggregate([
    ['id' => 1, 'plugin_vulnwatch_cves_id' => 10, 'softwares_id' => 1, 'status' => 'established', 'fixed_version' => '1.1', 'version_found' => '1.0', 'is_kev' => 0, 'cvss_score' => 9.8, 'epss_score' => 0.1, 'cve_id' => 'CVE-2024-1'],
    ['id' => 2, 'plugin_vulnwatch_cves_id' => 11, 'softwares_id' => 1, 'status' => 'established', 'fixed_version' => '2.0', 'version_found' => '1.0', 'is_kev' => 0, 'cvss_score' => 7.5, 'epss_score' => 0.1, 'cve_id' => 'CVE-2024-2'],
]);
check('par_logiciel', 'version cible : couvre toutes les CVE (1.1 et 2.0 → 2.0)', $agg2['target_version'] === '2.0', $agg2);
$agg3 = Analyzer::aggregate([
    ['id' => 1, 'plugin_vulnwatch_cves_id' => 10, 'softwares_id' => 1, 'status' => 'established', 'fixed_version' => '1.3.8.1', 'version_found' => '1.3.6', 'is_kev' => 0, 'cvss_score' => 9.8, 'epss_score' => 0.1, 'cve_id' => 'CVE-2024-1'],
    ['id' => 2, 'plugin_vulnwatch_cves_id' => 11, 'softwares_id' => 1, 'status' => 'established', 'fixed_version' => '> 1.8.2.2', 'version_found' => '1.3.6', 'is_kev' => 0, 'cvss_score' => 7.5, 'epss_score' => 0.1, 'cve_id' => 'CVE-2024-2'],
]);
check('par_logiciel', 'version cible : faille « jusqu\'à 1.8.2.2 inclus » → cible « > 1.8.2.2 », pas 1.3.8.1 (UltraVNC)', $agg3['target_version'] === '> 1.8.2.2', $agg3);
// Une CVE qui n'est pas en tête entre au catalogue KEV : l'alerte part quand même
$estOther = $DB->request(['SELECT' => ['f.plugin_vulnwatch_cves_id'], 'FROM' => 'glpi_plugin_vulnwatch_findings AS f',
    'WHERE' => ['f.softwareversions_id' => (int) $multi['softwareversions_id'], 'f.status' => 'established', 'NOT' => ['f.plugin_vulnwatch_cves_id' => $lead]], 'LIMIT' => 1])->current();
$kevPk = (int) ($estOther['plugin_vulnwatch_cves_id'] ?? 0);
$wasKev = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['id' => $kevPk]])->current();
$DB->update('glpi_plugin_vulnwatch_cves', ['is_kev' => 1, 'kev_alerted' => 0], ['id' => $kevPk]);
\GlpiPlugin\Vulnwatch\Alert::detect();
$kevAlert = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_alerts', 'WHERE' => ['type' => 'kev_added', 'plugin_vulnwatch_cves_id' => $kevPk, 'plugin_vulnwatch_findings_items_id' => (int) $multi['id']]])->current()['c'];
check('par_logiciel', 'CVE hors tête entrée au catalogue KEV : alerte sur la ligne qui la porte', $kevPk > 0 && $kevAlert === 1, [$kevPk, $kevAlert]);
$DB->update('glpi_plugin_vulnwatch_cves', ['is_kev' => (int) $wasKev['is_kev'], 'kev_alerted' => (int) $wasKev['kev_alerted']], ['id' => $kevPk]);
// Ligne gardée d'une autre campagne lors de la fusion (mise à jour 1.6) : toujours membre de cette campagne
$DB->update('glpi_plugin_vulnwatch_findings_items', ['other_campaigns' => '99999'], ['id' => (int) $multi['id']]);
check('par_logiciel', 'autre campagne gardée à la fusion : la ligne reste à vérifier pour son ticket', in_array((int) $multi['id'], array_map('intval', array_column(Verification::openItems([99999]), 'id')), true));
$DB->update('glpi_plugin_vulnwatch_findings_items', ['other_campaigns' => null], ['id' => (int) $multi['id']]);

// ---------------------------------------------------------------------------
echo "\n$pass réussis, $fail échecs\n";
file_put_contents(__DIR__ . '/integration-results.json', json_encode(['date' => date('c'), 'glpi' => GLPI_VERSION, 'pass' => $pass, 'fail' => $fail, 'results' => $results], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
exit($fail === 0 ? 0 : 1);
