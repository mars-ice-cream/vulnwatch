<?php

namespace GlpiPlugin\Vulnwatch;

use Agent;
use GlpiPlugin\Vulnwatch\Matching\Analyzer;
use ITILFollowup;
use Session;
use Ticket;

/**
 * Vérification d'une campagne quand le technicien passe son ticket en « Résolu ».
 *
 * 1. Le passage en « Résolu » enregistre une vérification (rien n'est fait pendant l'enregistrement du ticket).
 * 2. L'action automatique demande un inventaire immédiat à l'agent de chaque actif (comme le bouton
 *    « Forcer l'inventaire » de GLPI) : le plugin n'installe rien et n'exécute rien sur les postes.
 * 3. Quand tous les inventaires sont revenus, ou au bout du délai, l'analyse est relancée puis :
 *    tout est corrigé  → suivi + clôture du ticket (solution approuvée) ;
 *    il reste des actifs → suivi détaillé + réouverture du ticket (solution refusée), le technicien corrige
 *    puis repasse le ticket en « Résolu ».
 *
 * Échappatoire : quand la correction est faite mais que l'inventaire ne peut pas la montrer (version mal
 * remontée, poste qui n'arrive pas à s'inventorier), le technicien la déclare dans l'onglet VulnWatch du
 * ticket avec un motif. La déclaration est tracée, visible partout, et tombe d'elle-même dès qu'un
 * inventaire apporte une information nouvelle.
 */
final class Verification
{
    public const TABLE = 'glpi_plugin_vulnwatch_verifications';
    public const ITEMS = 'glpi_plugin_vulnwatch_findings_items';

    public const ATTEST_KINDS = [
        'detection'    => 'Corrigé, mais l\'inventaire remonte mal la version',
        'no_inventory' => 'Corrigé, mais l\'inventaire du poste est impossible',
    ];

    /** Actions d'une campagne encore à traiter (non corrigées, non acceptées). */
    private const OPEN_STATES = ['active', 'unverified'];

    // ------------------------------------------------------------------ déclenchement

    /** Hook ITEM_UPDATE sur Ticket. */
    public static function onTicketUpdate(Ticket $ticket): void
    {
        if (!in_array('status', $ticket->updates ?? [], true) || (int) $ticket->fields['status'] !== Ticket::SOLVED) {
            return;
        }
        self::start((int) $ticket->getID(), (int) Session::getLoginUserID());
    }

    /** @return int identifiant de la vérification créée, 0 si rien à vérifier */
    public static function start(int $ticketId, int $userId): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        if (!Config::getBool('verify_enabled')) {
            return 0;
        }
        $campaignIds = self::campaignsOfTicket($ticketId);
        if ($campaignIds === []) {
            return 0;
        }
        // Une seule vérification en cours par ticket : un nouveau « Résolu » remplace la précédente
        $DB->update(self::TABLE, ['status' => 'cancelled', 'date_end' => date('Y-m-d H:i:s')], ['tickets_id' => $ticketId, 'status' => 'pending']);
        $assets = self::assetsOf($campaignIds);
        $now = date('Y-m-d H:i:s');
        $requests = [];
        foreach ($assets as $key => $a) {
            $requests[$key] = ['itemtype' => $a['itemtype'], 'items_id' => $a['items_id'], 'name' => $a['name'], 'answer' => 'pending', 'detail' => ''];
        }
        $DB->insert(self::TABLE, [
            'entities_id' => self::ticketEntity($ticketId), 'plugin_vulnwatch_campaigns_id' => $campaignIds[0], 'tickets_id' => $ticketId,
            'users_id' => $userId, 'status' => 'pending', 'requests' => json_encode($requests, JSON_UNESCAPED_UNICODE), 'is_requested' => 0,
            'date_start' => $now, 'date_deadline' => date('Y-m-d H:i:s', time() + max(5, Config::getInt('verify_timeout')) * 60),
        ]);
        $id = (int) $DB->insertId();
        Logger::decision('verification_start', 'ticket', $ticketId, ['verification' => $id, 'assets' => count($assets)], self::ticketEntity($ticketId));
        return $id;
    }

    // ------------------------------------------------------------------ action automatique

    /** @return array{requested:int, concluded:int, cancelled:int} */
    public static function process(?Analyzer $analyzer = null, bool $force = false): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $out = ['requested' => 0, 'concluded' => 0, 'cancelled' => 0];
        $pending = iterator_to_array($DB->request(['FROM' => self::TABLE, 'WHERE' => ['status' => 'pending'], 'ORDER' => 'id']), false);
        if ($pending === []) {
            return $out;
        }
        $ready = [];
        foreach ($pending as $v) {
            $ticket = new Ticket();
            if (!$ticket->getFromDB((int) $v['tickets_id']) || $ticket->fields['is_deleted'] || (int) $ticket->fields['status'] !== Ticket::SOLVED) {
                // Le ticket a été rouvert, clos ou supprimé entre-temps : la décision appartient au technicien
                $DB->update(self::TABLE, ['status' => 'cancelled', 'date_end' => date('Y-m-d H:i:s')], ['id' => $v['id']]);
                $out['cancelled']++;
                continue;
            }
            if (!(int) $v['is_requested']) {
                $requests = self::requestInventories(json_decode((string) $v['requests'], true) ?: []);
                $DB->update(self::TABLE, ['requests' => json_encode($requests, JSON_UNESCAPED_UNICODE), 'is_requested' => 1], ['id' => $v['id']]);
                $v['requests'] = json_encode($requests);
                $v['is_requested'] = 1;
                $out['requested'] += count(array_filter($requests, static fn($r) => $r['answer'] === 'requested'));
                if ($requests !== []) {
                    self::followup((int) $v['tickets_id'], self::renderStart($requests, (string) $v['date_deadline']));
                }
            }
            if ($force || self::isReady($v)) {
                $ready[] = $v;
            }
        }
        if ($ready === []) {
            return $out;
        }
        // Une seule analyse pour toutes les vérifications prêtes
        ($analyzer ?? new Analyzer())->run();
        self::revalidateAttestations();
        foreach ($ready as $v) {
            self::conclude($v);
            $out['concluded']++;
        }
        return $out;
    }

    /** Tous les actifs ont envoyé un inventaire depuis le début, ou le délai est dépassé. */
    private static function isReady(array $v): bool
    {
        if (strtotime((string) $v['date_deadline']) <= time()) {
            return true;
        }
        $requests = json_decode((string) $v['requests'], true) ?: [];
        foreach (self::openItems(self::campaignsOfTicket((int) $v['tickets_id'])) as $i) {
            $key = $i['itemtype'] . '|' . $i['items_id'];
            // Correction déclarée, ou agent absent / injoignable : on n'attend pas un inventaire qui ne viendra pas
            if (self::isEffective($i) || (isset($requests[$key]) && $requests[$key]['answer'] !== 'requested')) {
                continue;
            }
            $asset = Inventory::assetState($i['itemtype'], (int) $i['items_id']);
            if ($asset['exists'] && !$asset['deleted'] && !self::freshSince($asset['last_inventory_update'], (string) $v['date_start'])) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param array<string, array<string,mixed>> $requests
     * @return array<string, array<string,mixed>>
     */
    private static function requestInventories(array $requests): array
    {
        foreach ($requests as $key => $r) {
            $agent = new Agent();
            if (!$agent->getFromDBByCrit(['itemtype' => $r['itemtype'], 'items_id' => (int) $r['items_id']])) {
                $requests[$key]['answer'] = 'no_agent';
                $requests[$key]['detail'] = 'Aucun agent GLPI rattaché à cet actif';
                continue;
            }
            [$requests[$key]['answer'], $requests[$key]['detail']] = self::askInventory($agent);
        }
        return $requests;
    }

    /**
     * Demande d'inventaire immédiate pour un actif (bouton de la vue par CVE), mêmes garde-fous.
     * @return array{0:string, 1:string} [requested|refused|unreachable|blocked|no_agent, détail]
     */
    public static function requestInventoryFor(string $itemtype, int $id): array
    {
        $agent = new Agent();
        if (!$agent->getFromDBByCrit(['itemtype' => $itemtype, 'items_id' => $id])) {
            return ['no_agent', 'Aucun agent GLPI rattaché à cet actif'];
        }
        return self::askInventory($agent);
    }

    /**
     * Même appel que le bouton « Forcer l'inventaire » de GLPI (GET /now sur l'agent), mais l'adresse et le
     * port venant de l'inventaire (donc du poste lui-même), ils sont contrôlés avant tout appel :
     * port dans la liste autorisée, IP résolue dans un réseau autorisé, IP épinglée (pas de DNS rebinding),
     * pas de proxy ni de redirection, délais courts, réponse ignorée.
     * @return array{0:string, 1:string}
     */
    private static function askInventory(Agent $agent): array
    {
        $port = (int) ($agent->fields['port'] ?? 0) ?: Agent::DEFAULT_PORT;
        if (!in_array($port, self::allowedPorts(), true)) {
            return ['blocked', 'Port d\'agent ' . $port . ' non autorisé (configuration VulnWatch)'];
        }
        $targets = [];
        $rejected = [];
        foreach ($agent->guessAddresses() as $host) {
            $host = trim((string) $host, " []\t");
            if ($host === '' || !preg_match('/^[A-Za-z0-9.:_-]{1,253}$/', $host)) {
                continue;
            }
            foreach (self::resolve($host) as $ip) {
                if (self::isAllowedAgentIp($ip)) {
                    $targets[$host . '|' . $ip] = [$host, $ip];
                } else {
                    $rejected[$ip] = true;
                }
            }
        }
        if ($targets === []) {
            return $rejected === []
                ? ['unreachable', 'Adresse de l\'agent introuvable (nom non résolu, aucune IP connue)']
                : ['blocked', 'Adresse de l\'agent hors des réseaux autorisés (' . implode(', ', array_slice(array_keys($rejected), 0, 3)) . ')'];
        }
        $refused = null;
        foreach ($targets as [$host, $ip]) {
            foreach (['http', 'https'] as $scheme) {
                $code = self::httpGetPinned($scheme, $host, $ip, $port);
                if ($code >= 200 && $code < 300) {
                    return ['requested', 'Inventaire demandé le ' . date('d/m/Y H:i')];
                }
                if ($code >= 400 && $code < 500) {
                    $refused = $code;
                }
            }
        }
        if ($refused !== null) {
            return ['refused', 'L\'agent a refusé la demande (HTTP ' . $refused . ') : ajouter le serveur GLPI à httpd-trust'];
        }
        return ['unreachable', 'Agent injoignable (éteint, hors réseau ou port ' . $port . ' filtré)'];
    }

    /** @return list<int> */
    public static function allowedPorts(): array
    {
        return array_values(array_filter(array_map('intval', preg_split('/[\s,;]+/', Config::get('verify_agent_ports')) ?: []), static fn($p) => $p > 0 && $p < 65536));
    }

    public static function isAllowedAgentIp(string $ip): bool
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        // Jamais : link-local (dont métadonnées cloud 169.254.169.254), multicast, adresse non spécifiée
        foreach (['169.254.0.0/16', '224.0.0.0/4', '0.0.0.0/8', 'fe80::/10', 'ff00::/8', '::/128'] as $deny) {
            if (Http\SafeHttpClient::ipInCidr($ip, $deny)) {
                return false;
            }
        }
        foreach (preg_split('/[\s,;]+/', Config::get('verify_agent_networks')) ?: [] as $cidr) {
            if ($cidr !== '' && Http\SafeHttpClient::ipInCidr($ip, $cidr)) {
                return true;
            }
        }
        return false;
    }

    /** @return list<string> */
    private static function resolve(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return [$host];
        }
        return array_values(array_unique(@gethostbynamel($host) ?: []));
    }

    /** Code HTTP de GET /now sur l'IP épinglée, 0 si pas de réponse. */
    private static function httpGetPinned(string $scheme, string $host, string $ip, int $port): int
    {
        $urlHost = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? '[' . $host . ']' : $host;
        $pin = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL            => $scheme . '://' . $urlHost . ':' . $port . '/now',
            CURLOPT_RESOLVE        => [$host . ':' . $port . ':' . $pin],
            CURLOPT_PROXY          => '',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT        => 10,
            CURLOPT_USERAGENT      => 'GLPI-VulnWatch',
            CURLOPT_WRITEFUNCTION  => static fn($c, string $chunk): int => strlen($chunk) > 65536 ? 0 : strlen($chunk), // réponse ignorée
        ]);
        curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $code;
    }

    private static function conclude(array $v): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $requests = json_decode((string) $v['requests'], true) ?: [];
        $campaignIds = self::campaignsOfTicket((int) $v['tickets_id']);
        $remaining = [];
        $declared = [];
        foreach (self::openItems($campaignIds) as $i) {
            $key = $i['itemtype'] . '|' . $i['items_id'];
            $asset = Inventory::assetState($i['itemtype'], (int) $i['items_id']);
            if (self::isEffective($i)) {
                $declared[$key] = $i + ['asset' => $asset['name']];
                continue;
            }
            $remaining[$key][] = $i + ['asset' => $asset['name'], 'fresh' => self::freshSince($asset['last_inventory_update'], (string) $v['date_start']),
                'request' => $requests[$key] ?? null, 'current' => self::currentVersions($i)];
        }
        $summary = self::summary($campaignIds);
        $ok = $remaining === [];
        $html = self::renderResult($ok, $summary, $remaining, $declared);
        $fu = new ITILFollowup();
        $input = ['itemtype' => Ticket::class, 'items_id' => (int) $v['tickets_id'], 'is_private' => 1, 'content' => $html, 'users_id' => 0];
        // Suivis privés : postes, versions, CVE et indices de configuration ne regardent pas le demandeur.
        // Mécanisme natif : « add_close » approuve la solution et clôt, « add_reopen » la refuse et
        // rouvre le ticket (En cours s'il est attribué, Nouveau sinon)
        $input[$ok ? 'add_close' : 'add_reopen'] = 1;
        $fu->add($input);
        if ($ok) {
            $DB->update(Campaign::TABLE, ['is_open' => 0, 'date_mod' => date('Y-m-d H:i:s')], ['id' => $campaignIds]);
        }
        $DB->update(self::TABLE, ['status' => $ok ? 'closed' : 'reopened', 'date_end' => date('Y-m-d H:i:s'),
            'result' => json_encode(['remaining' => array_keys($remaining), 'declared' => array_keys($declared), 'summary' => $summary], JSON_UNESCAPED_UNICODE)], ['id' => $v['id']]);
        Logger::decision($ok ? 'verification_closed' : 'verification_reopened', 'ticket', (int) $v['tickets_id'],
            ['verification' => (int) $v['id'], 'remaining' => array_keys($remaining), 'declared' => array_keys($declared)], (int) $v['entities_id']);
    }

    // ------------------------------------------------------------------ déclaration de correction (échappatoire)

    /**
     * @param list<int> $itemIds lignes findings_items
     * @return array{done:int, skipped:int, error:?string}
     */
    public static function attest(array $itemIds, string $kind, string $reason): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $reason = trim($reason);
        if (!isset(self::ATTEST_KINDS[$kind])) {
            return ['done' => 0, 'skipped' => 0, 'error' => 'Type de déclaration inconnu'];
        }
        if (mb_strlen($reason) < 10) {
            return ['done' => 0, 'skipped' => 0, 'error' => 'Indiquez ce qui a été fait (10 caractères minimum)'];
        }
        $done = 0;
        $skipped = 0;
        $now = date('Y-m-d H:i:s');
        foreach ($DB->request(['SELECT' => ['i.*', 'f.version_found'], 'FROM' => self::ITEMS . ' AS i',
            'INNER JOIN' => ['glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
            'WHERE' => ['i.id' => array_map('intval', $itemIds) ?: [0]]]) as $i) {
            if (!in_array($i['state'], self::OPEN_STATES, true) || (int) $i['plugin_vulnwatch_campaigns_id'] === 0
                || !Session::haveAccessToEntity((int) $i['entities_id']) || !self::canAct($i['itemtype'], (int) $i['items_id'])) {
                $skipped++;
                continue;
            }
            $asset = Inventory::assetState($i['itemtype'], (int) $i['items_id']);
            $DB->update(self::ITEMS, ['attest_kind' => $kind, 'attest_reason' => mb_substr($reason, 0, 2000), 'attest_users_id' => (int) Session::getLoginUserID(),
                'attest_date' => $now, 'attest_version' => mb_substr((string) $i['version_found'], 0, 255), 'attest_inventory_date' => $asset['last_inventory_update'], 'attest_validator_id' => 0, 'attest_validation_date' => null], ['id' => $i['id']]);
            Logger::decision('attest_' . $kind, 'finding_item', (int) $i['id'], ['reason' => $reason, 'version' => $i['version_found']], (int) $i['entities_id']);
            $done++;
        }
        return ['done' => $done, 'skipped' => $skipped, 'error' => null];
    }

    /**
     * Validation par une seconde personne (si la configuration l'exige) : autre compte que l'auteur,
     * droit Modifier de VulnWatch dans l'entité de l'actif.
     * @param list<int> $itemIds
     */
    public static function validate(array $itemIds): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $me = (int) Session::getLoginUserID();
        $done = 0;
        $skipped = 0;
        foreach ($DB->request(['FROM' => self::ITEMS, 'WHERE' => ['id' => array_map('intval', $itemIds) ?: [0], 'NOT' => ['attest_kind' => '']]]) as $i) {
            if ((int) $i['attest_users_id'] === $me || (int) $i['attest_validator_id'] > 0 || !in_array($i['state'], self::OPEN_STATES, true)
                || !Session::haveAccessToEntity((int) $i['entities_id']) || !self::canAct($i['itemtype'], (int) $i['items_id'])) {
                $skipped++;
                continue;
            }
            $DB->update(self::ITEMS, ['attest_validator_id' => $me, 'attest_validation_date' => date('Y-m-d H:i:s')], ['id' => $i['id']]);
            Logger::decision('attest_validated', 'finding_item', (int) $i['id'], ['author' => (int) $i['attest_users_id']], (int) $i['entities_id']);
            $done++;
        }
        return ['done' => $done, 'skipped' => $skipped];
    }

    /** La déclaration compte : présente et, si exigé, validée par une seconde personne. */
    public static function isEffective(array $i): bool
    {
        return ($i['attest_kind'] ?? '') !== '' && (!Config::getBool('attest_require_validation') || (int) ($i['attest_validator_id'] ?? 0) > 0);
    }

    public static function withdraw(int $itemId, string $why = 'Retirée par un technicien'): bool
    {
        /** @var \DBmysql $DB */
        global $DB;
        $i = $DB->request(['FROM' => self::ITEMS, 'WHERE' => ['id' => $itemId]])->current();
        if (!$i || $i['attest_kind'] === '' || !Session::haveAccessToEntity((int) $i['entities_id']) || !self::canAct($i['itemtype'], (int) $i['items_id'])) {
            return false;
        }
        self::clearAttestation($i, $why);
        return true;
    }

    /**
     * Une déclaration ne vaut que tant que l'inventaire n'apporte rien de nouveau :
     * - « inventaire impossible » tombe dès qu'un inventaire arrive (les vraies données décident) ;
     * - « version mal remontée » tombe si la version remontée change ;
     * - toutes tombent quand l'alerte est corrigée ou close (elles ne doivent pas masquer une régression).
     */
    public static function revalidateAttestations(): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $n = 0;
        foreach ($DB->request(['SELECT' => ['i.*', 'f.version_found'], 'FROM' => self::ITEMS . ' AS i',
            'INNER JOIN' => ['glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
            'WHERE' => ['NOT' => ['i.attest_kind' => '']]]) as $i) {
            $why = null;
            $maxDays = max(1, Config::getInt('attest_max_days'));
            if (!in_array($i['state'], self::OPEN_STATES, true)) {
                $why = 'Alerte corrigée ou close : déclaration plus nécessaire';
            } elseif ($i['attest_date'] !== null && strtotime((string) $i['attest_date']) < time() - $maxDays * 86400) {
                $why = sprintf(__('Déclaration échue (plus de %d jours) : à reconfirmer', 'vulnwatch'), $maxDays);
            } elseif ($i['attest_kind'] === 'no_inventory') {
                $asset = Inventory::assetState($i['itemtype'], (int) $i['items_id']);
                if ($asset['last_inventory_update'] !== null && ($i['attest_inventory_date'] === null
                    || strtotime($asset['last_inventory_update']) > strtotime((string) $i['attest_inventory_date']))) {
                    $why = 'Nouvel inventaire reçu : les données de l\'inventaire font foi';
                }
            } elseif (trim((string) $i['version_found']) !== trim((string) $i['attest_version'])) {
                $why = 'La version remontée a changé : les données de l\'inventaire font foi';
            }
            if ($why !== null) {
                self::clearAttestation($i, $why);
                $n++;
            }
        }
        return $n;
    }

    private static function clearAttestation(array $i, string $why): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $DB->update(self::ITEMS, ['attest_kind' => '', 'attest_reason' => null, 'attest_users_id' => 0, 'attest_date' => null, 'attest_version' => null,
            'attest_inventory_date' => null, 'attest_validator_id' => 0, 'attest_validation_date' => null], ['id' => $i['id']]);
        Logger::decision('attest_cleared', 'finding_item', (int) $i['id'], ['why' => $why, 'was' => $i['attest_kind']], (int) $i['entities_id']);
    }

    private static function canAct(string $itemtype, int $id): bool
    {
        return Session::haveRight('plugin_vulnwatch', UPDATE) && in_array($itemtype, Inventory::TAB_ITEMTYPES, true);
    }

    // ------------------------------------------------------------------ lectures

    /** @return list<int> */
    public static function campaignsOfTicket(int $ticketId): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        if ($ticketId <= 0) {
            return [];
        }
        return array_map('intval', array_column(iterator_to_array($DB->request(['SELECT' => 'id', 'FROM' => Campaign::TABLE,
            'WHERE' => ['tickets_id' => $ticketId], 'ORDER' => 'id']), false), 'id'));
    }

    /** @return array<string, array{itemtype:string, items_id:int, name:string}> */
    private static function assetsOf(array $campaignIds): array
    {
        $out = [];
        foreach (self::openItems($campaignIds) as $i) {
            if (self::isEffective($i)) {
                continue; // correction déclarée et validée : rien à demander à cet agent pour cette ligne
            }
            $key = $i['itemtype'] . '|' . $i['items_id'];
            $out[$key] ??= ['itemtype' => $i['itemtype'], 'items_id' => (int) $i['items_id'], 'name' => Inventory::assetState($i['itemtype'], (int) $i['items_id'])['name']];
        }
        return $out;
    }

    /** Rattachements de la campagne encore ouverts, hors risques acceptés. @return list<array<string,mixed>> */
    public static function openItems(array $campaignIds): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        if ($campaignIds === []) {
            return [];
        }
        return iterator_to_array($DB->request([
            'SELECT' => ['i.*', 'f.version_found', 'f.fixed_version', 'f.softwares_id', 'f.product_label', 'c.cve_id', 's.name AS software', 'm.name_norm', 'm.manufacturer_norm'],
            'FROM' => self::ITEMS . ' AS i',
            'INNER JOIN' => [
                'glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']],
                'glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['i' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
            ],
            'LEFT JOIN' => [
                'glpi_softwares AS s' => ['ON' => ['f' => 'softwares_id', 's' => 'id']],
                'glpi_plugin_vulnwatch_mappings AS m' => ['ON' => ['f' => 'plugin_vulnwatch_mappings_id', 'm' => 'id']],
            ],
            'WHERE' => ['i.plugin_vulnwatch_campaigns_id' => $campaignIds, 'i.state' => self::OPEN_STATES, 'i.plugin_vulnwatch_exceptions_id' => 0],
            'ORDER' => ['i.itemtype', 'i.items_id', 'c.cve_id'],
        ]), false);
    }

    /** @return array{total:int, fixed:int, accepted:int, open:int, declared:int} */
    private static function summary(array $campaignIds): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $s = ['total' => 0, 'fixed' => 0, 'accepted' => 0, 'open' => 0, 'declared' => 0];
        $seen = [];
        foreach ($DB->request(['SELECT' => ['itemtype', 'items_id', 'state', 'plugin_vulnwatch_exceptions_id', 'attest_kind', 'attest_validator_id'], 'FROM' => self::ITEMS,
            'WHERE' => ['plugin_vulnwatch_campaigns_id' => $campaignIds ?: [0]]]) as $r) {
            $key = $r['itemtype'] . '|' . $r['items_id'];
            $rank = (int) $r['plugin_vulnwatch_exceptions_id'] > 0 ? 1 : (in_array($r['state'], self::OPEN_STATES, true) ? (self::isEffective($r) ? 2 : 3) : 0);
            $seen[$key] = max($seen[$key] ?? 0, $rank); // l'état le plus défavorable de l'actif l'emporte
        }
        foreach ($seen as $rank) {
            $s['total']++;
            $s[['fixed', 'accepted', 'declared', 'open'][$rank]]++;
        }
        return $s;
    }

    /** @return list<string> versions actuellement installées du même logiciel sur l'actif */
    private static function currentVersions(array $i): array
    {
        if ((int) ($i['softwares_id'] ?? 0) === 0) {
            return [];
        }
        return array_column(Inventory::versionsOfSoftwareOnItem((int) $i['softwares_id'], $i['itemtype'], (int) $i['items_id'], $i['name_norm'] ?? null, $i['manufacturer_norm'] ?? null), 'name');
    }

    public static function lastForTicket(int $ticketId): ?array
    {
        /** @var \DBmysql $DB */
        global $DB;
        return $DB->request(['FROM' => self::TABLE, 'WHERE' => ['tickets_id' => $ticketId], 'ORDER' => 'id DESC', 'LIMIT' => 1])->current() ?: null;
    }

    private static function freshSince(?string $inventory, string $since): bool
    {
        return $inventory !== null && $inventory !== '' && strtotime($inventory) > strtotime($since);
    }

    private static function ticketEntity(int $ticketId): int
    {
        $t = new Ticket();
        return $t->getFromDB($ticketId) ? (int) $t->fields['entities_id'] : 0;
    }

    // ------------------------------------------------------------------ rendu des suivis

    private static function followup(int $ticketId, string $html): void
    {
        $fu = new ITILFollowup();
        // _no_reopen : un suivi d'information ne doit pas sortir le ticket de « Résolu »
        $fu->add(['itemtype' => Ticket::class, 'items_id' => $ticketId, 'is_private' => 1, 'content' => $html, 'users_id' => 0, '_no_reopen' => 1]);
    }

    /** @param array<string, array<string,mixed>> $requests */
    public static function renderStart(array $requests, string $deadline): string
    {
        $h = static fn($s) => htmlspecialchars((string) $s, ENT_QUOTES);
        $ok = array_filter($requests, static fn($r) => $r['answer'] === 'requested');
        $html = '<p><strong>VulnWatch — vérification en cours.</strong> Inventaire demandé à ' . count($ok) . ' actif(s) sur ' . count($requests) . '.</p>';
        $ko = array_filter($requests, static fn($r) => $r['answer'] !== 'requested');
        if ($ko !== []) {
            $html .= '<ul>';
            foreach ($ko as $r) {
                $html .= '<li>' . $h($r['name']) . ' : ' . $h($r['detail']) . '</li>';
            }
            $html .= '</ul><p>Ces actifs seront jugés sur leur dernier inventaire connu.</p>';
        }
        $html .= '<p>Résultat au plus tard le ' . $h(date('d/m/Y H:i', strtotime($deadline))) . ' : clôture si tout est corrigé, sinon le ticket repasse en cours avec la liste des actifs restants.</p>';
        return $html;
    }

    public static function renderResult(bool $ok, array $summary, array $remaining, array $declared): string
    {
        $h = static fn($s) => htmlspecialchars((string) $s, ENT_QUOTES);
        $head = sprintf(__('%d/%d actif(s) corrigé(s)', 'vulnwatch'), $summary['fixed'], $summary['total']);
        if ($summary['accepted'] > 0) {
            $head .= sprintf(__(', %d en risque accepté', 'vulnwatch'), $summary['accepted']);
        }
        if ($summary['declared'] > 0) {
            $head .= sprintf(__(', %d déclaré(s) corrigé(s) par un technicien', 'vulnwatch'), $summary['declared']);
        }
        if ($ok) {
            $html = '<p><strong>VulnWatch — vérification réussie.</strong> ' . $h($head) . '. Ticket clos.</p>';
        } else {
            $html = '<p><strong>VulnWatch — vérification incomplète.</strong> ' . $h($head) . '. Le ticket repasse en cours.</p><p>Reste à traiter :</p><ul>';
            foreach ($remaining as $rows) {
                $first = $rows[0];
                $cves = implode(', ', array_unique(array_column($rows, 'cve_id')));
                if ($first['attest_kind'] !== '') {
                    $why = 'correction déclarée par ' . getUserName((int) $first['attest_users_id']) . ', en attente de validation par une autre personne';
                } elseif (!$first['fresh']) {
                    $why = 'inventaire non reçu' . ($first['request'] ? ' (' . $first['request']['detail'] . ')' : '');
                } elseif ($first['state'] === 'unverified') {
                    $why = 'nouvelle version non exploitable : ' . ($first['fix_detail'] ?? '?');
                } else {
                    $cur = $first['current'] !== [] ? implode(', ', $first['current']) : (string) $first['version_found'];
                    $why = 'pas encore la bonne version (installée : ' . $cur . ($first['fixed_version'] ? ', attendue : ' . $first['fixed_version'] . ' ou plus' : '') . ')';
                }
                $html .= '<li><strong>' . $h($first['asset']) . '</strong> — ' . $h($why) . ' — ' . $h($cves) . '</li>';
            }
            $html .= '</ul><p>Après correction, repassez le ticket en « Résolu » : la vérification se relance. Si le poste est bien corrigé mais que l\'inventaire ne le montre pas, déclarez la correction dans l\'onglet VulnWatch du ticket.</p>';
        }
        if ($declared !== []) {
            $html .= '<p>Corrections déclarées (non confirmées par l\'inventaire) :</p><ul>';
            foreach ($declared as $d) {
                $who = 'déclaré par ' . getUserName((int) $d['attest_users_id'])
                    . ((int) $d['attest_validator_id'] > 0 ? ', validé par ' . getUserName((int) $d['attest_validator_id']) : '');
                $html .= '<li>' . $h($d['asset']) . ' — ' . $h(self::ATTEST_KINDS[$d['attest_kind']] ?? $d['attest_kind']) . ' : ' . $h($d['attest_reason'])
                    . ' (' . $h($who) . ')</li>';
            }
            $html .= '</ul>';
        }
        return $html;
    }

    /** Badge « Correction déclarée » (ligne de Report::items ou findings_items). */
    public static function badge(array $r): string
    {
        if (($r['attest_kind'] ?? '') === '') {
            return '';
        }
        $validated = (int) ($r['attest_validator_id'] ?? 0) > 0;
        $title = sprintf("%s\nMotif : %s\nDéclaré par %s le %s\n%s\nTombe dès qu'un inventaire apporte une information nouvelle, et au plus tard après %d jours.",
            self::ATTEST_KINDS[$r['attest_kind']] ?? $r['attest_kind'], $r['attest_reason'], getUserName((int) $r['attest_users_id']), $r['attest_date'],
            $validated ? 'Validé par ' . getUserName((int) $r['attest_validator_id']) . ' le ' . $r['attest_validation_date'] : 'Non validé', Config::getInt('attest_max_days'));
        return self::isEffective($r)
            ? " <span class='badge bg-info text-dark' title='" . Ui::e($title) . "'>Correction déclarée</span>"
            : " <span class='badge bg-warning text-dark' title='" . Ui::e($title) . "'>Correction déclarée, à valider</span>";
    }
}
