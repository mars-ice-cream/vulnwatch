<?php
// Serveur de jeux de test : php -S 127.0.0.2:8099 tests/fixture_router.php
$base = __DIR__ . '/fixtures';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$mode = @file_get_contents('/tmp/vulnwatch_fixture_mode') ?: 'normal';
header('Cache-Control: no-store');
switch (true) {
    case $path === '/nvd' && isset($_GET['lastModStartDate']):
        // Mode incrémental : 3 CVE, une par page, pour tester la reprise
        $ids = ['CVE-2024-9680', 'CVE-2024-11477', 'CVE-2023-4863'];
        $i = (int) ($_GET['startIndex'] ?? 0);
        header('Content-Type: application/json');
        $vulns = isset($ids[$i]) ? json_decode(file_get_contents("$base/nvd/{$ids[$i]}.json"), true)['vulnerabilities'] : [];
        echo json_encode(['resultsPerPage' => count($vulns), 'startIndex' => $i, 'totalResults' => count($ids), 'vulnerabilities' => $vulns]);
        break;
    case str_starts_with($path, '/eol/'):
        // endoflife.date : un fichier par produit, 404 sinon (comme l'API)
        file_put_contents('/tmp/vulnwatch_eol_queries', $path . "\n", FILE_APPEND);
        $slug = basename($path);
        if (preg_match('/^[a-z0-9-]+$/', $slug) && is_file("$base/eol/$slug.json")) {
            header('Content-Type: application/json');
            readfile("$base/eol/$slug.json");
        } else {
            http_response_code(404);
            echo '{"message":"not found"}';
        }
        break;
    case $path === '/nvd' && isset($_GET['virtualMatchString']):
        // Mode par produit : toutes les CVE de jeu de test dont un critère porte sur éditeur:produit, une par page
        file_put_contents('/tmp/vulnwatch_nvd_product_queries', $_SERVER['REQUEST_URI'] . "\n", FILE_APPEND);
        $vp = substr((string) $_GET['virtualMatchString'], strlen('cpe:2.3:*:'));
        $ids = [];
        foreach (glob("$base/nvd/*.json") as $f) {
            if (str_contains(file_get_contents($f), ':' . $vp . ':')) {
                $ids[] = basename($f, '.json');
            }
        }
        sort($ids);
        $i = (int) ($_GET['startIndex'] ?? 0);
        header('Content-Type: application/json');
        $vulns = isset($ids[$i]) ? json_decode(file_get_contents("$base/nvd/{$ids[$i]}.json"), true)['vulnerabilities'] : [];
        echo json_encode(['resultsPerPage' => count($vulns), 'startIndex' => $i, 'totalResults' => count($ids), 'vulnerabilities' => $vulns]);
        break;
    case $path === '/nvd':
        $id = preg_replace('/[^A-Z0-9-]/', '', strtoupper($_GET['cveId'] ?? ''));
        header('Content-Type: application/json');
        $f = "$base/nvd/$id.json";
        echo is_file($f) ? file_get_contents($f) : json_encode(['resultsPerPage' => 0, 'startIndex' => 0, 'totalResults' => 0, 'vulnerabilities' => []]);
        break;
    case $path === '/epss':
        // Scores EPSS fixes pour quelques CVE ; les autres sont absentes de la réponse, comme chez FIRST
        $scores = ['CVE-2024-9680' => ['0.62', '0.98'], 'CVE-2024-4577' => ['0.94', '0.99'], 'CVE-2024-6387' => ['0.35', '0.97'], 'CVE-2025-0101' => ['0.0042', '0.61']];
        $data = [];
        foreach (explode(',', (string) ($_GET['cve'] ?? '')) as $id) {
            if (isset($scores[$id])) {
                $data[] = ['cve' => $id, 'epss' => $scores[$id][0], 'percentile' => $scores[$id][1], 'date' => '2026-12-15'];
            }
        }
        header('Content-Type: application/json');
        echo json_encode(['status' => 'OK', 'status-code' => 200, 'total' => count($data), 'data' => $data]);
        break;
    case str_starts_with($path, '/cve5/'):
    case str_starts_with($path, '/osv/'):
    case str_starts_with($path, '/redhat/'):
        $dir = explode('/', $path)[1];
        $file = basename($path);
        $f = "$base/$dir/" . ($dir === 'redhat' ? $file : $file . '.json');
        if (!preg_match('/^[A-Za-z0-9.-]+$/', $file) || !is_file($f)) {
            http_response_code(404);
            echo '{"error":"not found"}';
            break;
        }
        header('Content-Type: application/json');
        readfile($f);
        break;
    case str_starts_with($path, '/msrc/'):
        // Avis CSAF du MSRC : /msrc/AAAA/msrc_cve-aaaa-nnnn.json
        if (!preg_match('~^/msrc/(\d{4})/(msrc_cve-\d{4}-\d{4,7}\.json)$~', $path, $m) || !is_file("$base/msrc/{$m[1]}/{$m[2]}")) {
            http_response_code(404);
            echo '{"error":"not found"}';
            break;
        }
        header('Content-Type: application/json');
        readfile("$base/msrc/{$m[1]}/{$m[2]}");
        break;
    case $path === '/kev.json':
        header('Content-Type: application/json');
        readfile("$base/kev.json");
        break;
    case $path === '/feeds/certfr.xml':
        if ($mode === 'certfr_down') { http_response_code(503); echo 'Service Unavailable'; break; }
        header('Content-Type: application/rss+xml');
        readfile("$base/feeds/certfr.xml");
        break;
    case $path === '/feeds/vendor.atom':
        header('Content-Type: application/atom+xml');
        readfile("$base/feeds/vendor.atom");
        break;
    case $path === '/feeds/xxe.xml':
        header('Content-Type: application/xml');
        readfile("$base/feeds/xxe.xml");
        break;
    case $path === '/feeds/error':
        http_response_code(500);
        echo 'boom';
        break;
    case $path === '/feeds/redirect-internal':
        header('Location: http://127.0.0.1:8099/kev.json');
        http_response_code(302);
        break;
    case $path === '/feeds/big':
        header('Content-Type: application/xml');
        echo '<rss version="2.0"><channel><title>big</title>' . str_repeat('<item><title>x</title></item>', 200000) . '</channel></rss>';
        break;
    default:
        http_response_code(404);
}
