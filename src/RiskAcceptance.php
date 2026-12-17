<?php

namespace GlpiPlugin\Vulnwatch;

use Session;

/**
 * Acceptation de risque tracée, par actif et par CVE (un rattachement findings_items) :
 * motif, échéance obligatoire, validateur, auteur, révocation. Pendant sa validité l'alerte
 * sort des listes « à traiter » et ne déclenche plus d'alerte ; à échéance elle revient
 * automatiquement et une alerte « acceptation échue » est émise.
 */
final class RiskAcceptance
{
    public const TABLE = 'glpi_plugin_vulnwatch_exceptions';
    public const MAX_DAYS = 366;

    /**
     * @param list<int> $findingItemIds
     * @return array{accepted:int, skipped:int, error:?string}
     */
    public static function accept(array $findingItemIds, string $reason, string $dateEnd, int $validatorId): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $reason = trim($reason);
        if (mb_strlen($reason) < 10) {
            return ['accepted' => 0, 'skipped' => 0, 'error' => 'Le motif est obligatoire (10 caractères minimum).'];
        }
        $d = \DateTimeImmutable::createFromFormat('!Y-m-d', $dateEnd);
        $today = new \DateTimeImmutable('today');
        if (!$d || $d->format('Y-m-d') !== $dateEnd || $d <= $today) {
            return ['accepted' => 0, 'skipped' => 0, 'error' => 'L\'échéance doit être une date future.'];
        }
        if ($d > $today->modify('+' . self::MAX_DAYS . ' days')) {
            return ['accepted' => 0, 'skipped' => 0, 'error' => sprintf('L\'échéance ne peut pas dépasser %d jours : le risque doit être réexaminé.', self::MAX_DAYS)];
        }
        if ($validatorId <= 0 || !(new \User())->getFromDB($validatorId)) {
            return ['accepted' => 0, 'skipped' => 0, 'error' => 'Le validateur est obligatoire.'];
        }
        $rows = $DB->request([
            'SELECT' => ['i.*', 'f.version_found', 's.name AS software'],
            'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
            'INNER JOIN' => ['glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
            'LEFT JOIN' => ['glpi_softwares AS s' => ['ON' => ['f' => 'softwares_id', 's' => 'id']]],
            'WHERE' => ['i.id' => array_map('intval', $findingItemIds), 'i.state' => 'active', Ui::entityCriteria('i')],
        ]);
        $done = 0;
        $now = date('Y-m-d H:i:s');
        foreach ($rows as $i) {
            if ((int) $i['plugin_vulnwatch_exceptions_id'] > 0) {
                self::revoke((int) $i['plugin_vulnwatch_exceptions_id'], 'Remplacée par une nouvelle acceptation');
            }
            $DB->insert(self::TABLE, [
                'entities_id' => (int) $i['entities_id'], 'plugin_vulnwatch_findings_items_id' => (int) $i['id'],
                'plugin_vulnwatch_cves_id' => (int) $i['plugin_vulnwatch_cves_id'], 'itemtype' => $i['itemtype'], 'items_id' => (int) $i['items_id'],
                'software' => mb_substr((string) $i['software'], 0, 255), 'version_found' => mb_substr((string) $i['version_found'], 0, 255),
                'reason' => $reason, 'date_end' => $dateEnd, 'users_id' => (int) Session::getLoginUserID(), 'users_id_validator' => $validatorId,
                'date_creation' => $now,
            ]);
            $eid = (int) $DB->insertId();
            $DB->update('glpi_plugin_vulnwatch_findings_items', ['plugin_vulnwatch_exceptions_id' => $eid], ['id' => (int) $i['id']]);
            Logger::decision('risk_accept', 'exception', $eid, ['finding_item' => (int) $i['id'], 'reason' => $reason, 'date_end' => $dateEnd, 'validator' => $validatorId], (int) $i['entities_id']);
            $done++;
        }
        return ['accepted' => $done, 'skipped' => count($findingItemIds) - $done, 'error' => null];
    }

    public static function revoke(int $id, string $reason): bool
    {
        /** @var \DBmysql $DB */
        global $DB;
        $e = $DB->request(['FROM' => self::TABLE, 'WHERE' => ['id' => $id, 'is_revoked' => 0, Ui::entityCriteria(self::TABLE)]])->current();
        if (!$e) {
            return false;
        }
        $DB->update(self::TABLE, ['is_revoked' => 1, 'users_id_revoke' => (int) Session::getLoginUserID(), 'revoke_reason' => mb_substr($reason, 0, 255),
            'date_revoke' => date('Y-m-d H:i:s')], ['id' => $id]);
        $DB->update('glpi_plugin_vulnwatch_findings_items', ['plugin_vulnwatch_exceptions_id' => 0], ['plugin_vulnwatch_exceptions_id' => $id]);
        Logger::decision('risk_revoke', 'exception', $id, ['reason' => $reason], (int) $e['entities_id']);
        return true;
    }

    /**
     * Fin des acceptations échues (appelée à chaque analyse, hors session : pas de restriction d'entité).
     * @return int nombre d'acceptations échues traitées
     */
    public static function expire(bool $silent = false): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $n = 0;
        foreach ($DB->request(['FROM' => self::TABLE, 'WHERE' => ['is_revoked' => 0, 'is_expired_notified' => 0, 'date_end' => ['<', date('Y-m-d')]]]) as $e) {
            $DB->update('glpi_plugin_vulnwatch_findings_items', ['plugin_vulnwatch_exceptions_id' => 0], ['plugin_vulnwatch_exceptions_id' => (int) $e['id']]);
            $DB->update(self::TABLE, ['is_expired_notified' => 1], ['id' => (int) $e['id']]);
            $still = $DB->request(['COUNT' => 'c', 'FROM' => 'glpi_plugin_vulnwatch_findings_items',
                'WHERE' => ['id' => (int) $e['plugin_vulnwatch_findings_items_id'], 'state' => 'active']])->current()['c'] > 0;
            // Inutile d'alerter si la vulnérabilité a été corrigée entre-temps
            if ($still) {
                $cve = $DB->request(['SELECT' => ['cve_id'], 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['id' => (int) $e['plugin_vulnwatch_cves_id']]])->current();
                Alert::record('exception_expired', (int) $e['entities_id'], 'exp|' . (int) $e['id'], [
                    'cves_id' => (int) $e['plugin_vulnwatch_cves_id'], 'findings_items_id' => (int) $e['plugin_vulnwatch_findings_items_id'],
                    'itemtype' => $e['itemtype'], 'items_id' => (int) $e['items_id'],
                    'summary' => sprintf('Risque accepté jusqu\'au %s (%s) — %s', $e['date_end'], $cve['cve_id'] ?? '', $e['reason']),
                ], $silent);
            }
            $n++;
        }
        return $n;
    }

    /** @return list<array<string,mixed>> acceptations visibles, les plus récentes d'abord */
    public static function listVisible(string $filter = 'active'): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $where = [Ui::entityCriteria('e')];
        $today = date('Y-m-d');
        if ($filter === 'active') {
            $where += ['e.is_revoked' => 0, 'e.date_end' => ['>=', $today]];
        } elseif ($filter === 'ended') {
            $where[] = ['OR' => ['e.is_revoked' => 1, 'e.date_end' => ['<', $today]]];
        }
        return iterator_to_array($DB->request([
            'SELECT' => ['e.*', 'c.cve_id', 'i.state AS istate'],
            'FROM' => self::TABLE . ' AS e',
            'LEFT JOIN' => [
                'glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['e' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
                'glpi_plugin_vulnwatch_findings_items AS i' => ['ON' => ['e' => 'plugin_vulnwatch_findings_items_id', 'i' => 'id']],
            ],
            'WHERE' => $where, 'ORDER' => ['e.date_end ASC', 'e.id DESC'], 'LIMIT' => 2000,
        ]), false);
    }

    public static function badge(array $r): string
    {
        if (empty($r['exc_id'])) {
            return '';
        }
        $title = sprintf("Motif : %s\nValidé par : %s\nSaisi par : %s le %s", $r['exc_reason'], getUserName((int) $r['exc_validator']), getUserName((int) $r['exc_user']), $r['exc_date']);
        return " <span class='badge bg-secondary' title='" . Ui::e($title) . "'>Risque accepté jusqu'au " . Ui::e(\Html::convDate($r['exc_end'])) . '</span>';
    }
}
