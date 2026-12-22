<?php

namespace GlpiPlugin\Vulnwatch;

use GlpiPlugin\Vulnwatch\Matching\Normalizer;
use GlpiPlugin\Vulnwatch\Matching\VersionComparator;
use Item_Ticket;
use ITILFollowup;
use Session;
use Ticket;

/**
 * Campagnes de correction : un ticket par (entité, produit, version cible).
 * Ré-ajouter des alertes déjà rattachées ne crée ni ticket ni suivi supplémentaire.
 * Le plugin suit les corrections ; il n'installe rien.
 */
final class Campaign
{
    public const TABLE = 'glpi_plugin_vulnwatch_campaigns';

    /**
     * @param list<int> $findingItemIds lignes de glpi_plugin_vulnwatch_findings_items
     * @return array{tickets_created:int, tickets_updated:int, items_added:int, skipped:int, tickets:list<int>, errors:list<string>}
     */
    public static function addFindingItems(array $findingItemIds, bool $includeStale = false): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $report = ['tickets_created' => 0, 'tickets_updated' => 0, 'items_added' => 0, 'skipped' => 0, 'stale' => [], 'tickets' => [], 'errors' => []];
        if ($findingItemIds === []) {
            return $report;
        }
        $rows = $DB->request([
            'SELECT' => ['i.id', 'i.itemtype', 'i.items_id', 'i.entities_id', 'i.state', 'i.plugin_vulnwatch_campaigns_id',
                'f.status', 'f.confidence', 'f.version_found', 'f.fixed_version', 'i.target_version', 'i.cve_count', 'f.rule_text', 'f.reasons', 'f.softwares_id',
                'c.cve_id', 'c.cvss_score', 'c.severity', 'c.is_kev', 'm.vendor', 'm.product', 's.name AS sname', 'f.product_label', 'f.source', 'f.os_key'],
            'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
            'INNER JOIN' => [
                'glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']],
                'glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['i' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
            ],
            // Un résultat issu d'un avis de distribution ou d'un bulletin Microsoft n'a pas d'association CPE
            'LEFT JOIN' => [
                'glpi_softwares AS s' => ['ON' => ['f' => 'softwares_id', 's' => 'id']],
                'glpi_plugin_vulnwatch_mappings AS m' => ['ON' => ['f' => 'plugin_vulnwatch_mappings_id', 'm' => 'id']],
            ],
            'WHERE' => ['i.id' => array_map('intval', $findingItemIds), 'i.state' => 'active', 'f.status' => ['established', 'to_check'],
                'i.plugin_vulnwatch_exceptions_id' => 0],
        ]);

        $groups = [];
        // Identifiants non retenus (déjà corrigés, non évalués, risque accepté, inexistants) : comptés comme ignorés
        $report['skipped'] = count(array_unique(array_map('intval', $findingItemIds))) - count($rows);
        foreach ($rows as $r) {
            if (!Session::haveAccessToEntity((int) $r['entities_id'])) {
                $report['skipped']++;
                continue; // isolation des entités, même si l'identifiant est forgé
            }
            // Inventaire ancien : le constat est peut-être déjà faux, on ne mobilise pas un technicien dessus
            $asset = Inventory::assetState((string) $r['itemtype'], (int) $r['items_id']);
            if (!$includeStale && Inventory::isStale($asset['last_inventory_update'])) {
                $report['stale'][$r['itemtype'] . '|' . $r['items_id']] = $asset['name'];
                continue;
            }
            $r['software'] = (string) ($r['sname'] ?? '') !== '' ? $r['sname'] : $r['product_label'];
            $productKey = match (true) {
                $r['source'] === 'msrc' => 'windows:' . implode('-', array_slice(explode('|', (string) $r['os_key']), 1, 2)), // un ticket par version de Windows
                $r['vendor'] !== null   => $r['vendor'] . ':' . $r['product'],
                default                 => 'paquet:' . Normalizer::softwareName((string) $r['software']),
            };
            $groups[(int) $r['entities_id'] . '|' . $productKey][] = $r;
        }

        foreach ($groups as $gk => $list) {
            [$entityId, $productKey] = explode('|', $gk, 2);
            $entityId = (int) $entityId;
            $target = self::targetVersion($list, $entityId);
            try {
                $campaign = self::findOpen($entityId, $productKey, $target);
                $new = array_values(array_filter($list, static fn($r) => (int) $r['plugin_vulnwatch_campaigns_id'] === 0
                    || (int) $r['plugin_vulnwatch_campaigns_id'] !== (int) ($campaign['id'] ?? -1)));
                if ($campaign !== null && $new === []) {
                    $report['skipped'] += count($list);
                    continue;
                }
                if ($campaign === null) {
                    $campaign = self::create($entityId, $productKey, $target, $list);
                    $report['tickets_created']++;
                    $new = $list;
                } else {
                    self::appendFollowup((int) $campaign['tickets_id'], $new);
                    $report['tickets_updated']++;
                }
                $report['tickets'][] = (int) $campaign['tickets_id'];
                foreach ($new as $r) {
                    $link = new Item_Ticket();
                    if (!$link->getFromDBByCrit(['tickets_id' => $campaign['tickets_id'], 'itemtype' => $r['itemtype'], 'items_id' => $r['items_id']])) {
                        $link->add(['tickets_id' => $campaign['tickets_id'], 'itemtype' => $r['itemtype'], 'items_id' => $r['items_id']]);
                    }
                    $DB->update('glpi_plugin_vulnwatch_findings_items', ['plugin_vulnwatch_campaigns_id' => $campaign['id']], ['id' => $r['id']]);
                    $report['items_added']++;
                }
                self::refreshTitle((int) $campaign['tickets_id'], (string) $list[0]['software'], $target);
                Logger::decision('ticket_manual', 'campaign', (int) $campaign['id'],
                    ['ticket' => (int) $campaign['tickets_id'], 'product' => $productKey, 'target' => $target, 'findings_items' => array_column($new, 'id')], $entityId);
            } catch (\Throwable $e) {
                $report['errors'][] = $productKey . ' : ' . $e->getMessage();
                Logger::log('Campagne ' . $gk . ' : ' . $e->getMessage());
            }
        }
        $report['tickets'] = array_values(array_unique($report['tickets']));
        $report['stale'] = array_values($report['stale']);
        return $report;
    }

    /** Version cible : celle approuvée pour l'entité si elle existe, sinon la plus haute version corrigée connue. */
    private static function targetVersion(array $list, int $entityId): string
    {
        $t = Target::findFor((string) $list[0]['software'], $entityId);
        if ($t !== null && $t['target_version'] !== null && $t['target_version'] !== '') {
            return (string) $t['target_version'];
        }
        $best = '';
        foreach ($list as $r) {
            $fv = (string) ($r['target_version'] ?? '') !== '' ? (string) $r['target_version'] : (string) ($r['fixed_version'] ?? '');
            if ($fv === '' || str_starts_with($fv, '>')) {
                continue;
            }
            if ($best === '' || (VersionComparator::compare($fv, $best) ?? 0) > 0) {
                $best = $fv;
            }
        }
        return $best;
    }

    private static function findOpen(int $entityId, string $productKey, string $target): ?array
    {
        /** @var \DBmysql $DB */
        global $DB;
        foreach ($DB->request(['FROM' => self::TABLE, 'WHERE' => ['entities_id' => $entityId, 'product_key' => $productKey, 'target_version' => $target, 'is_open' => 1]]) as $c) {
            $t = new Ticket();
            if ($t->getFromDB((int) $c['tickets_id']) && !$t->fields['is_deleted'] && !in_array((int) $t->fields['status'], [Ticket::SOLVED, Ticket::CLOSED], true)) {
                return $c;
            }
            $DB->update(self::TABLE, ['is_open' => 0, 'date_mod' => date('Y-m-d H:i:s')], ['id' => $c['id']]);
        }
        return null;
    }

    private static function create(int $entityId, string $productKey, string $target, array $list): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $software = (string) $list[0]['software'];
        $name = self::title($software, $target, count(array_unique(array_map(static fn($r) => $r['itemtype'] . $r['items_id'], $list))));
        $ticket = new Ticket();
        $input = [
            'name'        => mb_substr($name, 0, 255),
            'content'     => self::renderContent($list, $target, true),
            'entities_id' => $entityId,
            'type'        => Ticket::DEMAND_TYPE,
            'urgency'     => self::urgency($list),
        ];
        $id = $ticket->add($input);
        if (!$id) {
            throw new \RuntimeException('Création du ticket refusée par GLPI');
        }
        $now = date('Y-m-d H:i:s');
        $DB->insert(self::TABLE, ['entities_id' => $entityId, 'name' => mb_substr($name, 0, 255), 'product_key' => $productKey, 'target_version' => $target,
            'tickets_id' => $id, 'is_open' => 1, 'users_id' => (int) Session::getLoginUserID(), 'date_creation' => $now, 'date_mod' => $now]);
        return ['id' => (int) $DB->insertId(), 'tickets_id' => (int) $id];
    }

    private static function appendFollowup(int $ticketId, array $new): void
    {
        $fu = new ITILFollowup();
        // Privé : postes, versions et CVE sont des informations de reconnaissance, pas pour le demandeur
        $fu->add(['itemtype' => Ticket::class, 'items_id' => $ticketId, 'is_private' => 1,
            'content' => '<p>' . __('VulnWatch : nouveaux éléments rattachés à cette campagne.', 'vulnwatch') . '</p>' . self::renderContent($new, null, false)]);
    }

    private static function title(string $software, string $target, int $assets): string
    {
        return mb_substr(sprintf(__('[Vulnérabilités] %s%s — %d actif(s)', 'vulnwatch'), $software, $target !== '' ? ' → ' . $target : '', $assets), 0, 255);
    }

    /** Le titre reflète le nombre réel d'actifs liés au ticket, y compris ceux ajoutés par suivi. */
    private static function refreshTitle(int $ticketId, string $software, string $target): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $n = (int) $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_items_tickets', 'WHERE' => ['tickets_id' => $ticketId]])->current()['c'];
        $title = self::title($software, $target, $n);
        $t = new Ticket();
        if ($t->getFromDB($ticketId) && $t->fields['name'] !== $title) {
            $t->update(['id' => $ticketId, 'name' => $title]);
            $DB->update(self::TABLE, ['name' => $title, 'date_mod' => date('Y-m-d H:i:s')], ['tickets_id' => $ticketId]);
        }
    }

    private static function urgency(array $list): int
    {
        $max = 0;
        foreach ($list as $r) {
            $max = max($max, (float) ($r['cvss_score'] ?? 0) + (!empty($r['is_kev']) ? 3 : 0));
        }
        return $max >= 9 ? 5 : ($max >= 7 ? 4 : ($max >= 4 ? 3 : 2));
    }

    private static function renderContent(array $list, ?string $target, bool $intro): string
    {
        $h = static fn($s) => htmlescape((string) $s);
        $out = '';
        if ($intro) {
            $out .= '<p>Campagne de correction générée par VulnWatch à partir de l\'inventaire GLPI. Le plugin ne réalise aucune installation : '
                . 'la correction est vérifiée au prochain inventaire de chaque actif.</p>';
            $out .= '<p><strong>' . __('Correction proposée :', 'vulnwatch') . '</strong> ' . ($target !== null && $target !== '' ? 'mettre à jour vers ' . $h($target) . ' ou ultérieure (version cible)' : 'version corrigée non publiée par la source — voir les bulletins') . '</p>';
        }
        $out .= '<table border="1" cellpadding="3"><tr><th>' . __('Actif', 'vulnwatch') . '</th><th>CVE</th><th>' . __('Version relevée', 'vulnwatch') . '</th><th>' . __('Corrigée en', 'vulnwatch') . '</th><th>' . __('Statut / confiance', 'vulnwatch') . '</th><th>' . __('Raison', 'vulnwatch') . '</th></tr>';
        foreach ($list as $r) {
            $reasons = json_decode((string) $r['reasons'], true) ?: [];
            $out .= '<tr><td>' . $h($r['itemtype'] . ' #' . $r['items_id'] . ' ' . self::assetName($r['itemtype'], (int) $r['items_id'])) . '</td>'
                . '<td>' . $h($r['cve_id']) . (!empty($r['is_kev']) ? ' (KEV)' : '') . ((int) ($r['cve_count'] ?? 1) > 1 ? $h(sprintf(' + %d autre(s)', (int) $r['cve_count'] - 1)) : '') . '</td><td>' . $h($r['version_found']) . '</td>'
                . '<td>' . $h(($r['target_version'] ?? '') !== '' ? $r['target_version'] : ($r['fixed_version'] ?? '?')) . '</td><td>' . $h(($r['status'] === 'established' ? 'Correspondance établie' : 'À vérifier') . ' / ' . $r['confidence'] . ' %') . '</td>'
                . '<td>' . $h($r['rule_text'] . ' — ' . implode(' ; ', $reasons)) . '</td></tr>';
        }
        return $out . '</table>';
    }

    private static function assetName(string $itemtype, int $id): string
    {
        $item = getItemForItemtype($itemtype);
        return ($item && $item->getFromDB($id)) ? (string) $item->fields['name'] : '';
    }

    public static function normalizeKey(string $software): string
    {
        return Normalizer::softwareName($software);
    }

    /**
     * Suivi privé dans chaque ticket de campagne encore ouvert pour les postes corrigés depuis $since :
     * date de correction et durée d'exposition (première détection → correction).
     * @return int nombre de suivis ajoutés
     */
    /**
     * Lignes membres de ces campagnes : campagne principale de la ligne, ou une des autres campagnes
     * qu'elle a gardées lors de la fusion des lignes (mise à jour 1.6).
     * @param list<int> $campaignIds
     */
    public static function memberCriteria(array $campaignIds, string $alias = 'i'): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $p = $alias !== '' ? $alias . '.' : '';
        $ids = array_values(array_unique(array_map('intval', $campaignIds))) ?: [0];
        $or = [[$p . 'plugin_vulnwatch_campaigns_id' => $ids]];
        foreach ($ids as $id) {
            if ($id > 0) {
                $or[] = [new \Glpi\DBAL\QueryExpression('FIND_IN_SET(' . $id . ', ' . $DB->quoteName($p . 'other_campaigns') . ')')];
            }
        }
        return ['OR' => $or];
    }

    public static function notifyFixed(string $since): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $byCampaign = [];
        foreach ($DB->request(['SELECT' => ['i.*', 'c.cve_id', 'p.tickets_id'], 'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
            'INNER JOIN' => [
                'glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['i' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
                self::TABLE . ' AS p' => ['ON' => ['i' => 'plugin_vulnwatch_campaigns_id', 'p' => 'id']],
            ],
            'WHERE' => ['i.state' => 'fixed', 'i.date_fixed' => ['>=', $since], 'p.is_open' => 1],
            'ORDER' => ['i.itemtype', 'i.items_id']]) as $r) {
            $byCampaign[(int) $r['tickets_id']][$r['itemtype'] . '|' . $r['items_id']][] = $r;
        }
        $n = 0;
        foreach ($byCampaign as $ticketId => $assets) {
            $t = new Ticket();
            if (!$t->getFromDB($ticketId) || $t->fields['is_deleted'] || in_array((int) $t->fields['status'], [Ticket::CLOSED], true)) {
                continue;
            }
            $html = '<p><strong>' . __('VulnWatch — corrigé depuis la dernière analyse :', 'vulnwatch') . '</strong></p><ul>';
            foreach ($assets as $rows) {
                $first = $rows[0];
                $start = min(array_map(static fn($r) => strtotime((string) ($r['date_first_seen'] ?: $r['date_fixed'])), $rows));
                $days = max(0, (int) round((strtotime((string) $first['date_fixed']) - $start) / 86400));
                $html .= '<li><strong>' . htmlspecialchars(self::assetName($first['itemtype'], (int) $first['items_id']), ENT_QUOTES) . '</strong> — '
                    . htmlspecialchars(implode(', ', array_unique(array_column($rows, 'cve_id'))), ENT_QUOTES) . ' — '
                    . htmlspecialchars(sprintf(__('corrigé le %s', 'vulnwatch'), date('d/m/Y', strtotime((string) $first['date_fixed']))), ENT_QUOTES) . ' (' . htmlspecialchars((string) $first['fix_detail'], ENT_QUOTES)
                    . ') — ' . htmlspecialchars(sprintf(__('exposé %d j', 'vulnwatch'), $days), ENT_QUOTES) . '</li>';
            }
            $html .= '</ul>';
            (new ITILFollowup())->add(['itemtype' => Ticket::class, 'items_id' => $ticketId, 'is_private' => 1, 'users_id' => 0, 'content' => $html, '_no_reopen' => 1]);
            $n++;
        }
        return $n;
    }
}
