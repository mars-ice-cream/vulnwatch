<?php

/**
 * Tests unitaires sans GLPI (logique pure) : php tests/unit.php
 */

spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Vulnwatch\\';
    if (str_starts_with($class, $prefix)) {
        $f = __DIR__ . '/../src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
        if (is_file($f)) {
            require $f;
        }
    }
});

use GlpiPlugin\Vulnwatch\Http\SafeHttpClient;
use GlpiPlugin\Vulnwatch\Matching\Evaluator;
use GlpiPlugin\Vulnwatch\Matching\Mapper;
use GlpiPlugin\Vulnwatch\Matching\Normalizer;
use GlpiPlugin\Vulnwatch\Matching\VersionComparator as V;
use GlpiPlugin\Vulnwatch\Source\FeedParser;
use GlpiPlugin\Vulnwatch\Source\NvdConnector;
use GlpiPlugin\Vulnwatch\Source\Cve5Connector;
use GlpiPlugin\Vulnwatch\Source\DistroConnector;
use GlpiPlugin\Vulnwatch\Matching\Distro;
use GlpiPlugin\Vulnwatch\Matching\Dictionary;
use GlpiPlugin\Vulnwatch\Matching\WindowsBuild;
use GlpiPlugin\Vulnwatch\Matching\WindowsAnalyzer;
use GlpiPlugin\Vulnwatch\Source\MsrcConnector;

$pass = $fail = 0;
function check(string $name, bool $ok, string $detail = ''): void
{
    global $pass, $fail;
    $ok ? $pass++ : $fail++;
    echo ($ok ? "  ok   " : "  FAIL ") . $name . ($ok || $detail === '' ? '' : " — $detail") . "\n";
}

echo "Comparaison de versions\n";
foreach ([
    ['1.0', '1.0.0', 0], ['1.0.1', '1.0', 1], ['130.0', '131.0.2', -1], ['131.0.3', '131.0.2', 1], ['2.0rc1', '2.0', -1],
    ['2.0beta', '2.0alpha', 1], ['24.07', '24.7', 0], ['23.01', '24.07', -1], ['v1.2', '1.2', 0], ['10.0.19045.4529', '10.0.19045.3803', 1],
    ['116.0.5845.187', '116.0.5845.96', 1], ['9.6p1', '9.8', -1], ['1.2.3+build5', '1.2.3', 0],
] as [$a, $b, $exp]) {
    check("generic $a <=> $b = $exp", V::compare($a, $b) === $exp, var_export(V::compare($a, $b), true));
}
foreach ([['1:1.0-1', '2.0-1', 1], ['1.0~rc1-1', '1.0-1', -1], ['2.30-1ubuntu1', '2.30-1', 1], ['1.2.3-1', '1.2.3-10', -1], ['0:9.6p1-3', '9.6p1-3', 0]] as [$a, $b, $exp]) {
    check("dpkg $a <=> $b = $exp", V::compare($a, $b, 'dpkg') === $exp, var_export(V::compare($a, $b, 'dpkg'), true));
}
foreach ([['1.1.1k-12.el8', '1.1.1k-9.el8', 1], ['1.0~rc1', '1.0', -1], ['2.10', '2.9', 1], ['1.0a', '1.0', 1]] as [$a, $b, $exp]) {
    check("rpm $a <=> $b = $exp", V::compare($a, $b, 'rpm') === $exp, var_export(V::compare($a, $b, 'rpm'), true));
}
check('version vide non comparable', V::compare('', '1.0') === null);
check('version texte non comparable', V::compare('latest', '1.0') === null);
check('paquet Ubuntu détecté', V::looksLikeDistroPackage('1:9.6p1-3ubuntu13.5'));
check('paquet RHEL détecté', V::looksLikeDistroPackage('1.1.1k-12.el8_9'));
check('version Windows non détectée comme paquet', !V::looksLikeDistroPackage('131.0.2'));
check('partie amont Ubuntu', V::upstreamPart('1:9.6p1-3ubuntu13.5') === '9.6p1', V::upstreamPart('1:9.6p1-3ubuntu13.5'));

echo "Normalisation\n";
check('Firefox x64 fr', Normalizer::softwareName('Mozilla Firefox (x64 fr)') === 'mozilla firefox', Normalizer::softwareName('Mozilla Firefox (x64 fr)'));
check('7-Zip 23.01 (x64)', Normalizer::softwareName('7-Zip 23.01 (x64)') === '7-zip', Normalizer::softwareName('7-Zip 23.01 (x64)'));
check('Notepad++ (64-bit x64)', Normalizer::softwareName('Notepad++ (64-bit x64)') === 'notepad++', Normalizer::softwareName('Notepad++ (64-bit x64)'));
check('Éditeur Mozilla Corporation', Normalizer::manufacturer('Mozilla Corporation') === 'mozilla');
check('Éditeur Igor Pavlov', Normalizer::manufacturer('Igor Pavlov') === 'igor pavlov');
check('Produit CPE acrobat_reader_dc', Normalizer::cpeToken('acrobat_reader_dc') === 'acrobat reader dc');

echo "Associations\n";
$products = ['chrome' => ['google:chrome'], 'firefox' => ['mozilla:firefox'], 'php' => ['php:php']];
$known = ['google:chrome' => ['chrome'], 'mozilla:firefox' => ['firefox'], 'php:php' => ['php']];
$c = Mapper::candidates('mozilla firefox', 'mozilla', $products, $known);
check('Firefox : dictionnaire auto 95', $c[0]['status'] === 'auto' && $c[0]['confidence'] === 95 && $c[0]['product'] === 'firefox');
$c = Mapper::candidates('chrome', 'acme labs', $products, $known);
check('Chrome d\'un autre éditeur : proposé, pas auto', count($c) === 1 && $c[0]['status'] === 'proposed', json_encode($c));
$c = Mapper::candidates('google chrome', 'google', $products, $known);
check('Google Chrome : auto', $c !== [] && $c[0]['status'] === 'auto');
$c = Mapper::candidates('outil interne', 'ma societe', $products, $known);
check('Logiciel inconnu : aucun candidat', $c === []);
$c = Mapper::candidates('php', 'the php group', $products, $known);
check('PHP Group : auto par nom + éditeur', $c !== [] && $c[0]['status'] === 'auto', json_encode($c));

// Cas relevés sur un parc réel (GLPI test, décembre 2026)
$products2 = ['agent' => ['mcafee:agent', 'acronis:agent'], 'outlook' => ['microsoft:outlook']];
$known2 = ['mcafee:agent' => ['agent'], 'acronis:agent' => ['agent'], 'microsoft:sharepoint_server' => ['sharepoint', 'server'],
    'microsoft:sql_server' => ['sql', 'server'], 'microsoft:office' => ['office'], 'microsoft:access' => ['access'], 'microsoft:excel' => ['excel'],
    'microsoft:project' => ['project'], 'adobe:acrobat' => ['acrobat'], 'adobe:acrobat_reader' => ['acrobat', 'reader']];
$c = Mapper::candidates(Normalizer::softwareName('FusionInventory Agent 2.5.2 (x64 edition)'), Normalizer::manufacturer('FusionInventory Team'), $products2, $known2);
check('nom amputé de l\'éditeur : pas les « agent » des autres éditeurs', $c === [], json_encode($c));
$cand = static fn(string $n, string $m) => array_map(static fn($x) => $x['vendor'] . ':' . $x['product'],
    Mapper::candidates(Normalizer::softwareName($n), Normalizer::manufacturer($m), [], $known2, $n));
$c = $cand('SQL Server 2012 RS_SharePoint_SharedService', 'Microsoft Corporation');
check('composant SQL pour SharePoint : pas SharePoint Server', !in_array('microsoft:sharepoint_server', $c, true) && in_array('microsoft:sql_server', $c, true), json_encode($c));
check('« Global Secure Access Client » n\'est pas Microsoft Access', $cand('Global Secure Access Client', 'Microsoft Corporation') === []);
check('pack de langue Office : aucun produit proposé', $cand('Microsoft Office Access MUI (English) 2010', 'Microsoft Corporation') === []);
check('« Microsoft Office Excel 2010 » : Excel proposé', in_array('microsoft:excel', $cand('Microsoft Office Excel 2010', 'Microsoft Corporation'), true));
check('projet SQL Data-Tier : pas Microsoft Project', !in_array('microsoft:project', $cand('Microsoft SQL Server 2008 R2 Data-Tier Application Project', 'Microsoft Corporation'), true));
$c = $cand('Adobe Acrobat Reader DC', 'Adobe Inc.');
check('produit le plus précis : Acrobat Reader, pas Acrobat', in_array('adobe:acrobat_reader', $c, true) && !in_array('adobe:acrobat', $c, true), json_encode($c));

echo "Évaluation\n";
$crit = ['vendor' => 'mozilla', 'product' => 'firefox', 'criteria' => 'cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', 'cpe_version' => '*', 'cpe_update' => '*', 'target_sw' => '*',
    'version_start_including' => null, 'version_start_excluding' => null, 'version_end_including' => null, 'version_end_excluding' => '131.0.2', 'conditions' => null];
$auto = ['status' => 'auto', 'confidence' => 95];
$r = Evaluator::evaluate($crit, '130.0', $auto);
check('version affectée → établie', $r['status'] === 'established' && $r['fixed_version'] === '131.0.2', json_encode($r));
$r = Evaluator::evaluate($crit, '131.0.2', $auto);
check('borne exclusive : 131.0.2 non affectée', $r['status'] === 'not_affected');
$r = Evaluator::evaluate($crit, '', $auto);
check('version inconnue → non évalué', $r['status'] === 'not_evaluated');
$r = Evaluator::evaluate($crit, '130.0', ['status' => 'proposed', 'confidence' => 50]);
check('association ambiguë → à vérifier', $r['status'] === 'to_check' && $r['confidence'] <= 50);
$r = Evaluator::evaluate(['version_end_including' => '8.5.6', 'version_end_excluding' => null] + $crit, '8.5.6', $auto);
check('borne inclusive : 8.5.6 affectée', $r['status'] === 'established');
$r = Evaluator::evaluate(['version_start_including' => '128.0', 'version_end_excluding' => '128.3.1'] + $crit, '127.9', $auto);
check('sous la borne basse inclusive : non affectée', $r['status'] === 'not_affected');
$r = Evaluator::evaluate(['conditions' => 'avec l\'un de : microsoft:windows'] + $crit, '130.0', $auto);
check('condition AND non vérifiable → à vérifier', $r['status'] === 'to_check', json_encode($r));
$r = Evaluator::evaluate(['version_start_including' => '8.5', 'version_end_excluding' => '9.8', 'vendor' => 'openbsd', 'product' => 'openssh'] + $crit, '1:9.6p1-3ubuntu13.5', $auto);
check('paquet Ubuntu dans la plage amont → à vérifier (rétroportage)', $r['status'] === 'to_check', json_encode($r));
$r = Evaluator::evaluate(['version_end_excluding' => null, 'cpe_version' => '*', 'vendor' => 'acme', 'product' => 'tool'] + $crit, '130.0', $auto);
check('critère sans borne → à vérifier', $r['status'] === 'to_check');
$r = Evaluator::evaluate(['version_end_excluding' => null, 'cpe_version' => '*'] + $crit, '130.0', $auto);
check('critère sans borne sur Firefox (mise à jour automatique) → non évalué', $r['status'] === 'not_evaluated', json_encode($r));
$r = Evaluator::evaluate(['target_sw' => 'windows'] + $crit, '130.0', $auto, ['os_families' => ['linux']]);
check('plateforme cible absente → non affectée', $r['status'] === 'not_affected');
$r = Evaluator::evaluate(['target_sw' => 'windows'] + $crit, '130.0', $auto, ['os_families' => ['windows']]);
check('plateforme cible vérifiée → établie', $r['status'] === 'established');
$r = Evaluator::evaluate(['target_sw' => 'windows'] + $crit, '130.0', $auto, ['os_families' => ['unknown']]);
check('plateforme inconnue → à vérifier', $r['status'] === 'to_check');

$r = Evaluator::evaluate(['target_hw' => 'x86'] + $crit, '130.0', ['status' => 'validated', 'confidence' => 100], ['arch' => 'arm64']);
check('matériel cible non vérifiable → à vérifier', $r['status'] === 'to_check', json_encode($r));

// Versions par année (NVD) face aux builds (inventaire)
$ex = ['vendor' => 'microsoft', 'product' => 'exchange_server', 'criteria' => 'cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_23:*:*:*:*:*:*', 'cpe_version' => '2016',
    'cpe_update' => 'cumulative_update_23', 'target_sw' => '*', 'version_start_including' => null, 'version_start_excluding' => null, 'version_end_including' => null,
    'version_end_excluding' => null, 'conditions' => null];
$val = ['status' => 'validated', 'confidence' => 100];
$r = Evaluator::evaluate($ex, '15.1.2507.6', $val, ['name' => 'Microsoft Exchange Server']);
check('Exchange 15.1 face à « 2016 » : lu comme 2016, plus jamais « non affecté » à tort', $r['status'] === 'to_check', json_encode($r));
$r = Evaluator::evaluate($ex, '15.2.1544.4', $val, ['name' => 'Microsoft Exchange Server']);
check('Exchange 15.2 (2019) face à « 2016 » : non affecté', $r['status'] === 'not_affected', json_encode($r));
$r = Evaluator::evaluate($ex, '15.2.2562.17', $val, ['name' => 'Microsoft Exchange Server']);
check('Exchange Subscription Edition : édition non déterminable → non évalué', $r['status'] === 'not_evaluated', json_encode($r));
$sql = ['product' => 'sql_server', 'cpe_version' => '2016', 'cpe_update' => '*', 'criteria' => 'cpe:2.3:a:microsoft:sql_server:2016:*:*:*:*:*:*:*'] + $ex;
$r = Evaluator::evaluate($sql, '13.0.5026.0', $val, ['name' => 'SQL Server 2016 Standard Edition Database Engine Services']);
check('SQL Server 2016 (13.0) : affecté', $r['status'] === 'established', json_encode($r));
$r = Evaluator::evaluate($sql, '15.0.2000.5', $val, ['name' => 'SQL Server 2019 Database Engine Services']);
check('SQL Server 2019 face à « 2016 » : non affecté', $r['status'] === 'not_affected', json_encode($r));
$r = Evaluator::evaluate($sql, '10.50.6000.34', $val, ['name' => 'Microsoft SQL Server 2008 R2']);
check('SQL Server 2008 R2 lu comme 2008_r2', str_contains(implode(' ', $r['reasons']), '2008_r2') && $r['status'] === 'not_affected', json_encode($r));
$lv = ['vendor' => 'ni', 'product' => 'labview', 'cpe_version' => '*', 'version_end_including' => '2012', 'cpe_update' => '*', 'criteria' => 'cpe:2.3:a:ni:labview:*:*:*:*:*:*:*:*'] + $ex;
$r = Evaluator::evaluate($lv, '21.0.1', $val, ['name' => 'NI LabVIEW Runtime 2021 SP1 f2']);
check('LabVIEW 2021 face à « ≤ 2012 » : non affecté (plus de faux positif)', $r['status'] === 'not_affected', json_encode($r));
$r = Evaluator::evaluate(['product' => 'unknown_suite'] + $sql, '13.0.1', $val, ['name' => 'Suite sans annee']);
check('année inconnue et build sans table : non évalué', $r['status'] === 'not_evaluated', json_encode($r));

echo "NVD : critères et conditions\n";
$nvd = json_decode(file_get_contents(__DIR__ . '/fixtures/nvd/CVE-2024-4577.json'), true)['vulnerabilities'][0]['cve'];
$cr = NvdConnector::extractCriteria($nvd['configurations']);
check('PHP sur Windows : 2 critères vulnérables avec condition', count($cr) === 2 && str_contains((string) $cr[0]['conditions'], 'microsoft:windows'), json_encode($cr));
[$score, $ver] = NvdConnector::pickCvss($nvd['metrics']);
check('CVSS 3.1 retenu', $score === 9.8 && $ver === '3.1');

echo "Flux RSS / Atom\n";
$p = FeedParser::parse(file_get_contents(__DIR__ . '/fixtures/feeds/certfr.xml'));
check('RSS 2.0 : 6 articles bruts', $p['format'] === 'rss2' && count($p['items']) === 6);
check('CVE extraite d\'un lien HTML', in_array('CVE-2024-9680', $p['items'][0]['cves'], true));
check('CVE en minuscules normalisée', $p['items'][1]['cves'] === ['CVE-2024-11477']);
check('article sans CVE', $p['items'][2]['cves'] === []);
check('deux CVE dans un article', count($p['items'][4]['cves']) === 2);
check('script supprimé du résumé', !str_contains($p['items'][0]['summary'], 'alert'));
check('lien javascript: refusé', $p['items'][5]['link'] === '');
$p = FeedParser::parse(file_get_contents(__DIR__ . '/fixtures/feeds/vendor.atom'));
check('Atom : 2 entrées, CVE dans content HTML', $p['format'] === 'atom' && $p['items'][1]['cves'] === ['CVE-2023-4863']);
try {
    FeedParser::parse(file_get_contents(__DIR__ . '/fixtures/feeds/xxe.xml'));
    check('XXE refusé', false);
} catch (InvalidArgumentException $e) {
    check('XXE refusé', str_contains($e->getMessage(), 'XXE'));
}

echo "SSRF : adresses\n";
foreach (['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '::1', 'fe80::1', 'fd00::1', '::ffff:10.0.0.1', '0.0.0.0',
    // Écritures hexadécimales et encapsulations d'IPv4 (revue de sécurité 1.1.1)
    '::ffff:7f00:1', '::ffff:a9fe:a9fe', '::7f00:1', '::127.0.0.1', '0:0:0:0:0:ffff:7f00:1', '2002:7f00:1::1', '2001:0:4136:e378::1',
    'fec0::1', '64:ff9b::a9fe:a9fe', '::', 'ff02::1', '192.88.99.1', '2001:db8::1'] as $ip) {
    check("$ip refusée", !SafeHttpClient::isPublicIp($ip));
}
foreach (['8.8.8.8', '2a00:1450:4007:80e::200e'] as $ip) {
    check("$ip acceptée", SafeHttpClient::isPublicIp($ip));
}
$h = SafeHttpClient::withoutSensitiveHeaders(['apiKey' => 'secret', 'Accept' => 'application/json', 'Authorization' => 'x']);
check('redirection vers un autre serveur : clé d\'API retirée', $h === ['Accept' => 'application/json']);
check('redirection relative résolue', SafeHttpClient::resolveRelative('https://a.example/x/y.xml', '/z') === 'https://a.example/z');


echo "\nDistributions Linux\n";
$fx = __DIR__ . '/fixtures';
check('détection Ubuntu 24.04', Distro::detect('Ubuntu', '24.04.1 LTS (Noble Numbat)') === ['distro' => 'ubuntu', 'release' => '24.04', 'derivative' => null]);
check('détection Debian 12', (Distro::detect('Debian GNU/Linux', '12 (bookworm)')['release'] ?? '') === '12');
check('détection RHEL 9.4', (Distro::detect('Red Hat Enterprise Linux', '9.4 (Plow)') ?? [])['release'] === '9');
$rk = Distro::detect('Rocky Linux', '9.4 (Blue Onyx)');
check('Rocky Linux → avis Red Hat, dérivée signalée', $rk['distro'] === 'redhat' && $rk['release'] === '9' && $rk['derivative'] === 'Rocky Linux');
check('Windows non concerné', Distro::detect('Windows', '23H2') === null);
check('paquet binaire → paquets source candidats', Distro::sourceCandidates('openssh-server') === ['openssh-server', 'openssh']);
check('epoch dpkg pris en compte', Distro::compare('1:9.6p1-3ubuntu13.5', '1:9.6p1-3ubuntu13.3', 'ubuntu') === 1 && Distro::compare('9.9', '1:1.0', 'debian') !== null);
check('dpkg : epoch absent = 0 (2.0-1 < 1:1.0-1)', Distro::compare('2.0-1', '1:1.0-1', 'debian') === -1 && Distro::compare('2.0-1', '1:1.0-1', 'ubuntu') === -1);
check('epoch absent côté inventaire rpm : ignoré', Distro::compare('8.7p1-38.el9', '0:8.7p1-38.el9_4.1', 'redhat') === -1);

$u = DistroConnector::parseOsv(json_decode(file_get_contents("$fx/osv/UBUNTU-CVE-2024-6387.json"), true), 'ubuntu');
$by = array_column($u, null, 'release');
check('OSV Ubuntu : 24.04 corrigé en 1:9.6p1-3ubuntu13.3', ($by['24.04']['status'] ?? '') === 'fixed' && $by['24.04']['fixed_version'] === '1:9.6p1-3ubuntu13.3' && $by['24.04']['package'] === 'openssh');
check('OSV Ubuntu : binaires conservés', in_array('openssh-server', json_decode((string) $by['24.04']['binaries'], true), true));
check('OSV Ubuntu : 22.04 affecté sans correctif', ($by['22.04']['status'] ?? '') === 'affected');
check('OSV Ubuntu : Pro/FIPS ignoré', count($u) === 2);
$d = DistroConnector::parseOsv(json_decode(file_get_contents("$fx/osv/DEBIAN-CVE-2024-6387.json"), true), 'debian');
check('OSV Debian : 12 et 13', array_column($d, 'fixed_version', 'release') === ['12' => '1:9.2p1-2+deb12u3', '13' => '1:9.7p1-7']);
$rh = DistroConnector::parseRedHat(json_decode(file_get_contents("$fx/redhat/CVE-2024-6387.json"), true));
$by = array_column($rh, null, 'release');
check('Red Hat : RHEL 9 corrigé (RHSA-2024:4312), EUS ignoré', ($by['9']['fixed_version'] ?? '') === '8.7p1-38.el9_4.1' && $by['9']['advisory'] === 'RHSA-2024:4312');
check('Red Hat : RHEL 7 et 8 non affectés, conteneurs ignorés', ($by['7']['status'] ?? '') === 'not_affected' && ($by['8']['status'] ?? '') === 'not_affected' && count($rh) === 3);

$adv = ['distro' => 'ubuntu', 'release' => '24.04', 'package' => 'openssh', 'status' => 'fixed', 'fixed_version' => '1:9.6p1-3ubuntu13.3', 'advisory' => 'UBUNTU-CVE-2024-6387'];
$v = Distro::verdict($adv, 'openssh-server', '1:9.6p1-3ubuntu13.5', null, 'binary');
check('rétroportage installé → non affecté', $v['status'] === 'not_affected' && str_contains($v['reasons'][0], 'rétroportage'));
$v = Distro::verdict($adv, 'openssh-server', '1:9.6p1-3ubuntu13', null, 'binary');
check('version antérieure au correctif → établi (confiance 95)', $v['status'] === 'established' && $v['confidence'] === 95 && $v['fixed_version'] === '1:9.6p1-3ubuntu13.3');
$v = Distro::verdict(['distro' => 'redhat', 'release' => '9', 'package' => 'openssh', 'status' => 'fixed', 'fixed_version' => '8.7p1-38.el9_4.1', 'advisory' => 'RHSA-2024:4312'],
    'openssh-server', '8.7p1-38.el9', 'Rocky Linux', 'prefix');
check('dérivée + rapprochement par nom → confiance réduite (65), à vérifier', $v['status'] === 'to_check' && $v['confidence'] === 65);
$v = Distro::verdict(['distro' => 'ubuntu', 'release' => '22.04', 'package' => 'openssh', 'status' => 'affected', 'fixed_version' => null, 'advisory' => 'X'], 'openssh', '1:8.9p1-3', null, 'exact');
check('affecté sans correctif → établi', $v['status'] === 'established');
$v = Distro::verdict(['distro' => 'redhat', 'release' => '8', 'package' => 'openssh', 'status' => 'not_affected', 'fixed_version' => null, 'advisory' => ''], 'openssh', '8.0p1-19.el8', null, 'exact');
check('non affecté selon la distribution', $v['status'] === 'not_affected');

echo "\nCVE.org (CVE 5)\n";
$r = json_decode(file_get_contents("$fx/cve5/CVE-2025-0101.json"), true);
$c = Cve5Connector::extractCriteria($r['containers']);
check('CISA-ADP prioritaire, CPE repris', count($c) === 1 && $c[0]['source'] === 'cve5-adp' && $c[0]['vendor'] === 'mozilla' && $c[0]['product'] === 'firefox');
check('plage lessThan → borne exclue', ($c[0]['version_end_excluding'] ?? '') === '131.0.2' && ($c[0]['version_start_including'] ?? '') === '', json_encode($c[0]));
$cv = Cve5Connector::pickCvss($r['containers']);
check('CVSS repris de l\'ADP CISA', $cv[0] === 8.8 && $cv[4] === 'CISA-ADP', json_encode($cv));
$r = json_decode(file_get_contents("$fx/cve5/CVE-2025-0102.json"), true);
$c = Cve5Connector::extractCriteria($r['containers']);
check('CNA sans CPE : produit déduit, condition forçant « à vérifier »', count($c) === 1 && $c[0]['source'] === 'cve5-cna' && $c[0]['product'] === '7-zip' && str_contains((string) $c[0]['conditions'], 'CNA'), json_encode($c));
check('versions git ignorées', ($c[0]['version_end_excluding'] ?? '') === '24.07');
check('CVSS v4 du CNA', Cve5Connector::pickCvss($r['containers'])[1] === '4.0');


echo "\nDictionnaire d'associations\n";
$dict = json_decode(file_get_contents(__DIR__ . '/../data/dictionary.json'), true);
$bad = [];
$n = 0;
foreach ($dict['products'] as $p) {
    foreach ($p['examples'] ?? [] as $ex) {
        $n++;
        $m = Dictionary::match(Normalizer::softwareName($ex), '');
        if (($m['vendor'] ?? '') . ':' . ($m['product'] ?? '') !== $p['cpe'] || $m['status'] !== 'auto') {
            $bad[] = $ex . ' → ' . Normalizer::softwareName($ex) . ' → ' . json_encode($m);
        }
    }
}
check("dictionnaire : $n exemples réels reconnus avec le bon produit", $bad === [], implode(' | ', $bad));
check('chaque produit du dictionnaire a au moins un exemple', count(array_filter($dict['products'], static fn($p) => empty($p['examples']))) === 0);
$m = Dictionary::match(Normalizer::softwareName('Chrome'), Normalizer::manufacturer('Acme Labs'));
check('éditeur inattendu → seulement proposé', ($m['status'] ?? '') === 'proposed' && $m['confidence'] < 60, json_encode($m));
$m = Dictionary::match(Normalizer::softwareName('Google Chrome'), Normalizer::manufacturer('Google LLC'));
check('éditeur concordant → automatique', ($m['status'] ?? '') === 'auto');
check('Firefox ESR non confondu avec Firefox', Dictionary::match(Normalizer::softwareName('Mozilla Firefox ESR (x64 fr)'), 'mozilla')['product'] === 'firefox_esr');
check('OpenVPN Connect non confondu avec OpenVPN', Dictionary::match(Normalizer::softwareName('OpenVPN Connect'), 'openvpn')['product'] === 'connect');
check('logiciel inconnu : rien inventé', Dictionary::match(Normalizer::softwareName('Outil métier interne'), 'ma societe') === null);
foreach (['KB5048685' => 'Correctif', 'Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810' => 'exécution', 'Sage 100cloud Comptabilité' => 'gestion',
    'Realtek Audio Driver' => 'Pilote', 'Microsoft Office Professionnel Plus 2016' => 'Office'] as $name => $word) {
    $r = Dictionary::knownWithoutData(Normalizer::softwareName($name));
    check("connu sans données : $name", $r !== null && str_contains($r, $word), (string) $r . ' / ' . Normalizer::softwareName($name));
}
check('Firefox n\'est pas « sans données »', Dictionary::knownWithoutData('mozilla firefox') === null);
// Applications et composants intégrés à Windows (noms relevés sur un parc réel, anglais et localisés)
foreach (['MicrosoftWindows.Client.CoreAI', 'WindowsAppRuntime.1.7', 'Microsoft.UI.Xaml.2.8', 'Microsoft WindowsCalculator', 'Xbox Game UI',
    'Paramètres', 'Explorateur de fichiers', 'Écran de verrouillage par défaut de Windows', 'Windows Defender SmartScreen',
    'Module d\'expérience locale français (France)', 'mstsc-4b0a31aa-df6a-4307-9b47-d5cc50009643',
    'EPSON ET-3700 Series Printer Uninstall', 'Désinstallation de l\'imprimante EPSON SC-P7500 Series', 'Nero BurnRights 10 Help'] as $name) {
    check("intégré à Windows ou sans données : $name", Dictionary::knownWithoutData(Normalizer::softwareName($name)) !== null, Normalizer::softwareName($name));
}
// … sans masquer les applications du Store qui ont leurs propres CVE
foreach (['Microsoft HEVCVideoExtension', 'Raw Image Extension', 'Microsoft WindowsTerminal', 'Terminal Windows', 'Snipping Tool', 'Paint 3D',
    'Microsoft Microsoft3DViewer', 'Microsoft MSPaint', 'App Installer', 'Microsoft DesktopAppInstaller', 'Microsoft Photos', 'Microsoft WindowsNotepad',
    'Microsoft WebMediaExtensions', 'Microsoft ScreenSketch', 'Power Automate', 'Skype', 'OneDrive', 'Notepad++'] as $name) {
    check("garde ses CVE : $name", Dictionary::knownWithoutData(Normalizer::softwareName($name)) === null, Normalizer::softwareName($name));
}


echo "\nWindows (bulletins Microsoft)\n";
$w = WindowsBuild::fromInventory('Microsoft Windows 11 Professionnel', '10.0.22631', '22631.4602', '64-bit', '23H2');
check('inventaire GLPI Agent ≥ 1.5 : build complet reconstitué', $w['build'] === '10.0.22631.4602' && $w['family'] === 'client' && $w['base'] === '22631' && $w['arch'] === 'x64', json_encode($w));
$w = WindowsBuild::fromInventory('Microsoft Windows 11 Professionnel', '10.0.22631', null, '64-bit', '23H2');
check('agent ancien : build de base seul', $w['build'] === null && $w['base'] === '22631');
$w = WindowsBuild::fromInventory('Microsoft Windows Server 2022 Standard', '10.0.20348', '20348.2582', '64-bit');
check('serveur détecté', $w['family'] === 'server' && $w['build'] === '10.0.20348.2582');
check('ARM64', WindowsBuild::fromInventory('Microsoft Windows 11 Famille', '10.0.26100', '26100.2605', 'Arm64')['arch'] === 'arm64');
check('service pack d\'un autre build ignoré', WindowsBuild::fromInventory('Microsoft Windows 10 Pro', '10.0.19045', '22631.1', '64-bit')['build'] === null);
check('pas Windows → null', WindowsBuild::fromInventory('Ubuntu', '6.8.0', null, 'x86_64') === null);
check('produit MSRC client x64', WindowsBuild::fromMsrcProduct('Windows 11 Version 23H2 for x64-based Systems') === ['family' => 'client', 'arch' => 'x64']);
check('produit MSRC serveur', WindowsBuild::fromMsrcProduct('Windows Server 2022 (Server Core installation)')['family'] === 'server');
check('produit Office ignoré', WindowsBuild::fromMsrcProduct('Microsoft Office LTSC 2021 for 64-bit editions') === null);
check('comparaison de builds', WindowsBuild::compare('10.0.22631.4037', '10.0.22631.3880') === 1 && WindowsBuild::compare('10.0.22631.999', '10.0.22631.4037') === -1);

$fx = MsrcConnector::parseCsaf(json_decode(file_get_contents(__DIR__ . '/fixtures/msrc/2024/msrc_cve-2024-38063.json'), true));
$byKey = [];
foreach ($fx as $f) {
    $byKey[WindowsBuild::key($f['family'], $f['base_build'], $f['arch']) . ($f['branch'] === 'hotpatch' ? '|hp' : '')] = $f;
}
check('avis CSAF : 5 versions de Windows dont 24H2 en 2 filières (Server Core fusionné, Office ignoré)', count($fx) === 6, json_encode(array_keys($byKey)));
check('Windows 11 23H2 x64 : build 10.0.22631.4037, KB5041585', ($byKey['client|22631|x64']['fixed_build'] ?? '') === '10.0.22631.4037' && $byKey['client|22631|x64']['kb'] === '5041585');
check('Server 2022 : KB5041160', ($byKey['server|20348|x64']['kb'] ?? '') === '5041160');

$f = $byKey['client|22631|x64'] + ['cve_id' => 'CVE-2024-38063'];
$r = WindowsAnalyzer::decide(['family' => 'client', 'base' => '22631', 'arch' => 'x64', 'build' => '10.0.22631.3880', 'label' => ''], $f, []);
check('build antérieur → établi', $r['status'] === 'established' && $r['confidence'] === 95 && str_contains($r['rule_text'], 'KB5041585'));
$r = WindowsAnalyzer::decide(['family' => 'client', 'base' => '22631', 'arch' => 'x64', 'build' => '10.0.22631.4602', 'label' => ''], $f, []);
check('build plus récent (mise à jour cumulative) → non affecté', $r['status'] === 'not_affected');
$r = WindowsAnalyzer::decide(['family' => 'client', 'base' => '22631', 'arch' => 'x64', 'build' => null, 'label' => ''], $f, ['5041585' => true]);
check('build inconnu, KB présente → non affecté', $r['status'] === 'not_affected' && $r['confidence'] === 80);
$r = WindowsAnalyzer::decide(['family' => 'client', 'base' => '22631', 'arch' => 'x64', 'build' => null, 'label' => ''], $f, []);
check('build inconnu, KB absente → à vérifier (jamais établi)', $r['status'] === 'to_check' && $r['confidence'] <= 40);

// Filière hotpatch et KB cumulatives (cas réel : poste hotpatch, KB du bulletin absente, build plus élevé)
$csaf = ['product_tree' => ['branches' => [['category' => 'vendor', 'name' => 'Microsoft', 'branches' => [
    ['category' => 'product_name', 'name' => 'Windows 11 Version 24H2 for x64-based Systems', 'branches' => [
        ['category' => 'product_version_range', 'name' => '<10.0.26100.6584', 'product' => ['product_id' => '1']]]]]]]],
    'vulnerabilities' => [['product_status' => ['known_affected' => ['1']], 'remediations' => [
        ['category' => 'vendor_fix', 'details' => '10.0.26100.6584:Security Update:https://support.microsoft.com/help/5065426', 'url' => 'https://support.microsoft.com/help/5065426', 'product_ids' => ['1']],
        ['category' => 'vendor_fix', 'details' => '10.0.26100.6508:Security Hotpatch Update:https://support.microsoft.com/help/5065474', 'url' => 'https://support.microsoft.com/help/5065474', 'product_ids' => ['1']],
    ]]]];
$hp = MsrcConnector::parseCsaf($csaf);
$byBranch = array_column($hp, null, 'branch');
check('bulletin 24H2 : une ligne par filière', count($hp) === 2 && $byBranch['standard']['fixed_build'] === '10.0.26100.6584'
    && $byBranch['hotpatch']['fixed_build'] === '10.0.26100.6508' && $byBranch['hotpatch']['kb'] === '5065474', json_encode($hp));
$rows = array_map(static fn($r) => $r + ['cve_id' => 'CVE-2025-TEST'], $hp);
$w24 = static fn(?string $b) => ['family' => 'client', 'base' => '26100', 'arch' => 'x64', 'build' => $b, 'label' => ''];
$r = WindowsAnalyzer::decide($w24('10.0.26100.6600'), $rows, []);
check('build ≥ build standard → non affecté, sans parler de KB, résultat partagé', $r['status'] === 'not_affected' && !$r['per_asset'] && !str_contains(implode(' ', $r['reasons']), 'non installée'), json_encode($r, JSON_UNESCAPED_UNICODE));
$r = WindowsAnalyzer::decide($w24('10.0.26100.6508'), $rows, ['5065474' => true]);
check('filière hotpatch : build hotpatch + KB hotpatch → non affecté, résultat propre à l\'actif', $r['status'] === 'not_affected' && $r['confidence'] === 90 && $r['per_asset'], json_encode($r, JSON_UNESCAPED_UNICODE));
$r = WindowsAnalyzer::decide($w24('10.0.26100.6510'), $rows, []);
check('entre build hotpatch et build standard, sans KB → à vérifier, jamais établi', $r['status'] === 'to_check', json_encode($r, JSON_UNESCAPED_UNICODE));
$r = WindowsAnalyzer::decide($w24('10.0.26100.4946'), $rows, ['5065474' => true]);
check('build antérieur aux deux filières → établi', $r['status'] === 'established' && str_contains($r['rule_text'], 'hotpatch'), json_encode($r, JSON_UNESCAPED_UNICODE));
$idx = ['5072001' => ['build' => '10.0.26100.7171', 'branch' => 'standard']];
$r = WindowsAnalyzer::decide($w24(null), $rows, ['5072001' => true], $idx);
check('build inconnu, KB cumulative plus récente connue → non affecté', $r['status'] === 'not_affected' && $r['confidence'] === 75 && str_contains($r['reasons'][0], 'KB5072001'), json_encode($r, JSON_UNESCAPED_UNICODE));
$r = WindowsAnalyzer::decide($w24(null), $rows, ['5041585' => true], ['5041585' => ['build' => '10.0.26100.1000', 'branch' => 'standard']]);
check('build inconnu, KB connue mais plus ancienne → à vérifier', $r['status'] === 'to_check', json_encode($r, JSON_UNESCAPED_UNICODE));

// Vue d'une CVE : regroupement par actif
$g = \GlpiPlugin\Vulnwatch\Ui::groupByAsset([
    ['itemtype' => 'Computer', 'items_id' => 1, 'priority' => ['score' => 40], 'id' => 'a1'],
    ['itemtype' => 'Computer', 'items_id' => 2, 'priority' => ['score' => 94], 'id' => 'b1'],
    ['itemtype' => 'Computer', 'items_id' => 1, 'priority' => ['score' => 30], 'id' => 'a2'],
    ['itemtype' => 'Computer', 'items_id' => 2, 'priority' => ['score' => 94], 'id' => 'b2'],
]);
check('regroupement par actif : lignes d\'un même actif contiguës, actif le plus prioritaire d\'abord', array_column($g, 'id') === ['b1', 'b2', 'a1', 'a2'], json_encode(array_column($g, 'id')));
check('nombre d\'actifs distincts', \GlpiPlugin\Vulnwatch\Ui::assetCount($g) === 2);

// Échappement CPE pour les requêtes NVD par produit
check('CPE : « & » échappé, le reste inchangé', \GlpiPlugin\Vulnwatch\Source\NvdProductConnector::cpeEscape('driver_&_support_assistant') === 'driver_\&_support_assistant'
    && \GlpiPlugin\Vulnwatch\Source\NvdProductConnector::cpeEscape('7-zip') === '7-zip' && \GlpiPlugin\Vulnwatch\Source\NvdProductConnector::cpeEscape('node.js') === 'node.js',
    \GlpiPlugin\Vulnwatch\Source\NvdProductConnector::cpeEscape('driver_&_support_assistant'));

// Fins de vie : choix de la version de Windows dans les données endoflife.date
$eolRel = static function (string $slug): array {
    return \GlpiPlugin\Vulnwatch\Eol::parseProduct(file_get_contents(__DIR__ . '/fixtures/eol/' . $slug . '.json'))['releases'];
};
$wr = \GlpiPlugin\Vulnwatch\Eol::windowsRelease($eolRel('windows'), 'client', '19044', 'Windows 10 Entreprise LTSC 2021');
check('LTSC Entreprise 21H2 : branche -e-lts, pas IoT', ($wr['name'] ?? '') === '10-21h2-e-lts', json_encode($wr));
$wr = \GlpiPlugin\Vulnwatch\Eol::windowsRelease($eolRel('windows'), 'client', '19044', 'Windows 10 IoT Entreprise LTSC 2021');
check('LTSC IoT 21H2 : branche -iot-lts', ($wr['name'] ?? '') === '10-21h2-iot-lts', json_encode($wr));
$wr = \GlpiPlugin\Vulnwatch\Eol::windowsRelease($eolRel('windows-server'), 'server', '9600', 'Microsoft Windows Server 2012 R2 Standard');
check('Windows Server 2012 R2 (build 6.3.9600) reconnu', ($wr['name'] ?? '') === '2012-r2', json_encode($wr));
$wr = \GlpiPlugin\Vulnwatch\Eol::windowsRelease($eolRel('windows-server'), 'server', '20348', 'Microsoft Windows Server 2022 Standard');
check('Windows Server 2022 toujours reconnu', ($wr['name'] ?? '') === '2022', json_encode($wr));

// Rattachement d'un paquet binaire à un paquet source par le début du nom
$pa = [\GlpiPlugin\Vulnwatch\Matching\Distro::class, 'prefixAllowed'];
check('nom : openssh-server → openssh autorisé', $pa('openssh-server', 'openssh'));
check('nom : linux-base → linux (noyau) refusé', !$pa('linux-base', 'linux') && !$pa('linux-firmware', 'linux'));
check('nom : linux-image-6.8.0-45-generic → linux autorisé', $pa('linux-image-6.8.0-45-generic', 'linux'));
check('nom : libyaml-tiny-perl → libyaml refusé (module Perl)', !$pa('libyaml-tiny-perl', 'libyaml'));
check('critère sans version ni plage = « toutes versions »', \GlpiPlugin\Vulnwatch\Matching\Analyzer::unbounded(['cpe_version' => '*'])
    && \GlpiPlugin\Vulnwatch\Matching\Analyzer::unbounded(['cpe_version' => '-']) && !\GlpiPlugin\Vulnwatch\Matching\Analyzer::unbounded(['cpe_version' => '*', 'version_end_excluding' => '2.0'])
    && !\GlpiPlugin\Vulnwatch\Matching\Analyzer::unbounded(['cpe_version' => '2000']));

// Version réelle des runtimes .NET (l'inventaire remonte la version du paquet WiX)
$ev = [\GlpiPlugin\Vulnwatch\Inventory::class, 'effectiveVersion'];
check('.NET Runtime 8.0.34 inventorié 64.136.61665 → 8.0.34', $ev('Microsoft .NET Runtime - 8.0.34 (x64)', '64.136.61665') === '8.0.34');
check('Desktop Runtime 10.0.16 inventorié 80.64.63230 → 10.0.16', $ev('Microsoft Windows Desktop Runtime - 10.0.16 (x64)', '80.64.63230') === '10.0.16');
check('ASP.NET Core 8.0.11.24521 : gardée (même majeure)', $ev('Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)', '8.0.11.24521') === '8.0.11.24521');
check('Desktop Runtime 10.0.14.50000 : gardée', $ev('Microsoft Windows Desktop Runtime - 10.0.14 (x64)', '10.0.14.50000') === '10.0.14.50000');
check('Firefox : jamais touché', $ev('Mozilla Firefox 128.0 (x64 fr)', '128.0') === '128.0');
// Conditions « système » de la NVD vérifiées par l'OS inventorié
$cn = ['vendor' => 'microsoft', 'product' => '.net', 'criteria' => 'cpe:2.3:a:microsoft:.net:*:*:*:*:*:*:*:*', 'cpe_version' => '*', 'cpe_update' => '*', 'target_sw' => '*',
    'version_start_including' => '8.0', 'version_start_excluding' => null, 'version_end_including' => null, 'version_end_excluding' => '8.0.20', 'conditions' => "avec l'un de : apple:macos | linux:linux_kernel"];
$val = ['status' => 'validated', 'confidence' => 100];
$r = Evaluator::evaluate($cn, '8.0.10', $val, ['os_families' => ['windows']]);
check('CVE macOS/Linux seulement, poste Windows → non affecté', $r['status'] === 'not_affected', json_encode($r));
$r = Evaluator::evaluate(['conditions' => "avec l'un de : microsoft:windows | apple:macos"] + $cn, '8.0.10', $val, ['os_families' => ['windows']]);
check('condition Windows sur un poste Windows → établi, plus « non vérifiable »', $r['status'] === 'established', json_encode($r));
$r = Evaluator::evaluate(['conditions' => "avec l'un de : microsoft:visual_studio_2022"] + $cn, '8.0.10', $val, ['os_families' => ['windows']]);
check('condition sur un autre logiciel (Visual Studio) → à vérifier', $r['status'] === 'to_check', json_encode($r));
$r = Evaluator::evaluate(['target_sw' => 'android', 'conditions' => null] + $cn, '8.0.10', $val, ['os_families' => ['windows']]);
check('Outlook pour Android face à un poste Windows → non affecté', $r['status'] === 'not_affected', json_encode($r));

// Dictionnaire 2026.12.3 : logiciels très répandus non reconnus sur un parc réel
$m = Dictionary::match(Normalizer::softwareName('CrowdStrike Windows Sensor'), Normalizer::manufacturer('CrowdStrike, Inc.'));
check('CrowdStrike Windows Sensor → crowdstrike:falcon', ($m['vendor'] ?? '') . ':' . ($m['product'] ?? '') === 'crowdstrike:falcon', json_encode($m));
$m = Dictionary::match(Normalizer::softwareName('Microsoft Intune Management Extension'), Normalizer::manufacturer('Microsoft Corporation'));
check('Intune Management Extension → microsoft:intune_management_extension', ($m['product'] ?? '') === 'intune_management_extension', json_encode($m));
$m = Dictionary::match(Normalizer::softwareName('OneDrive'), Normalizer::manufacturer('Microsoft Corporation'));
check('OneDrive → microsoft:onedrive', ($m['product'] ?? '') === 'onedrive', json_encode($m));
foreach (['Internet Explorer', 'Internet Explorer (64bit)', 'CrowdStrike Sensor Platform', 'CrowdStrike Device Control', 'CrowdStrike Firmware Analysis', 'Adobe Refresh Manager',
    'Microsoft .NET Host FX Resolver (x64)', 'Microsoft .NET Host (x64)', 'FusionInventory Agent 2.5.2 (x64 edition)', 'Microsoft Teams Meeting Add-in for Microsoft Office',
    'Office 16 Click-to-Run Extensibility Component'] as $name) {
    check("sans données propres : $name", Dictionary::knownWithoutData(Normalizer::softwareName($name)) !== null, Normalizer::softwareName($name));
}
check('CrowdStrike Windows Sensor garde ses CVE', Dictionary::knownWithoutData(Normalizer::softwareName('CrowdStrike Windows Sensor')) === null);

echo "\n$pass réussis, $fail échecs\n";
exit($fail === 0 ? 0 : 1);
