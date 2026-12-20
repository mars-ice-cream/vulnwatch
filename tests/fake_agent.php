<?php
// Faux agent GLPI pour les tests : php -S 127.0.0.3:62354 tests/fake_agent.php (et :62355 qui refuse)
$port = (int) $_SERVER['SERVER_PORT'];
file_put_contents('/tmp/vw_agent_hits', $port . ' ' . $_SERVER['HTTP_HOST'] . ' ' . $_SERVER['REQUEST_URI'] . "\n", FILE_APPEND);
if ($port === 62355) {
    http_response_code(403);
    echo 'Access denied';
    return true;
}
echo $_SERVER['REQUEST_URI'] === '/now' ? 'OK' : 'status: waiting';
return true;
