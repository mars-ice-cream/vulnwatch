<?php

namespace GlpiPlugin\Vulnwatch;

use Notification;
use Notification_NotificationTemplate;
use NotificationEvent;
use NotificationTemplate;
use NotificationTemplateTranslation;

/**
 * Alertes à faire connaître sans attendre l'ouverture du tableau de bord :
 *  - new_p1            : une nouvelle alerte établie de priorité P1 ;
 *  - kev_added         : une CVE touchant le parc entre au catalogue CISA KEV ;
 *  - regression        : une version vulnérable réapparaît après correction ;
 *  - exception_expired : une acceptation de risque arrive à échéance.
 *
 * Elles passent par les notifications natives de GLPI (courriel et/ou notification dans GLPI),
 * regroupées par entité et par type à chaque analyse. Aucun ticket n'est créé.
 */
final class Alert extends Compat\PluginRightDbtm
{
    public const TABLE = 'glpi_plugin_vulnwatch_alerts';

    public const EVENTS = [
        'new_p1'            => 'Nouvelle vulnérabilité P1',
        'kev_added'         => 'CVE du parc entrée au catalogue KEV',
        'regression'        => 'Régression : version vulnérable réapparue',
        'exception_expired' => 'Acceptation de risque échue',
    ];

    /** Libellés traduits des événements (EVENTS reste en français : une constante ne peut pas appeler __()). */
    public static function events(): array
    {
        return [
            'new_p1'            => __('Nouvelle vulnérabilité P1', 'vulnwatch'),
            'kev_added'         => __('CVE du parc entrée au catalogue KEV', 'vulnwatch'),
            'regression'        => __('Régression : version vulnérable réapparue', 'vulnwatch'),
            'exception_expired' => __('Acceptation de risque échue', 'vulnwatch'),
        ];
    }

    public static function getTypeName($nb = 0)
    {
        return _n('Alerte VulnWatch', 'Alertes VulnWatch', $nb, 'vulnwatch');
    }

    public static function getTable($classname = null)
    {
        return self::TABLE;
    }

    public function isEntityAssign()
    {
        return true;
    }

    public function maybeRecursive()
    {
        return false;
    }

    /** GLPI instancie la classe à vide pour préparer la file des notifications. */
    public function getEntityID()
    {
        return (int) ($this->fields['entities_id'] ?? 0);
    }

    /** Enregistre une alerte une seule fois (clé de déduplication). */
    public static function record(string $type, int $entityId, string $dedupKey, array $data = [], bool $silent = false): bool
    {
        /** @var \DBmysql $DB */
        global $DB;
        $dedupKey = mb_substr($dedupKey, 0, 191);
        if ($DB->request(['COUNT' => 'c', 'FROM' => self::TABLE, 'WHERE' => ['dedup_key' => $dedupKey]])->current()['c'] > 0) {
            return false;
        }
        $now = date('Y-m-d H:i:s');
        $DB->insert(self::TABLE, [
            'entities_id' => $entityId, 'type' => $type, 'dedup_key' => $dedupKey,
            'plugin_vulnwatch_cves_id' => (int) ($data['cves_id'] ?? 0),
            'plugin_vulnwatch_findings_items_id' => (int) ($data['findings_items_id'] ?? 0),
            'itemtype' => $data['itemtype'] ?? null, 'items_id' => (int) ($data['items_id'] ?? 0),
            'priority_score' => (int) ($data['priority'] ?? 0),
            'summary' => mb_substr((string) ($data['summary'] ?? ''), 0, 512),
            'date_creation' => $now,
            // Première analyse après installation : on constate l'existant sans tout notifier d'un coup
            'date_notified' => $silent ? $now : null,
        ]);
        return true;
    }

    /**
     * Repère les situations à signaler après une analyse. Les alertes couvertes par une
     * acceptation de risque valide sont ignorées. À la toute première détection (installation
     * ou mise à jour), l'existant est enregistré sans notification pour ne pas inonder les boîtes.
     * @return array<string,int>
     */
    public static function detect(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $silent = Config::get('alerts_initialized') !== '1';
        $n = ['new_p1' => 0, 'kev_added' => 0, 'regression' => 0, 'exception_expired' => RiskAcceptance::expire($silent)];

        $base = [
            'SELECT' => ['i.id', 'i.entities_id', 'i.itemtype', 'i.items_id', 'i.is_regression', 'i.date_regression', 'i.inventory_date', 'i.date_first_seen', 'i.plugin_vulnwatch_cves_id',
                'f.status AS fstatus', 'f.confidence', 'f.version_found', 's.name AS software', 'f.product_label',
                'c.cve_id', 'c.cvss_score', 'c.cvss_version', 'c.severity', 'c.is_kev', 'c.kev_due_date', 'c.kev_alerted', 'c.epss_score', 'c.epss_percentile',
                'ctx.criticality', 'ctx.exposure', 'i.is_hint'],
            'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
            'INNER JOIN' => [
                'glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']],
                'glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['i' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
            ],
            'LEFT JOIN' => [
                'glpi_softwares AS s' => ['ON' => ['f' => 'softwares_id', 's' => 'id']],
                'glpi_plugin_vulnwatch_assetcontexts AS ctx' => ['ON' => ['ctx' => 'items_id', 'i' => 'items_id', ['AND' => ['ctx.itemtype' => new \Glpi\DBAL\QueryExpression($DB->quoteName('i.itemtype'))]]]],
            ],
            'WHERE' => ['i.state' => 'active', 'i.plugin_vulnwatch_exceptions_id' => 0, 'f.status' => ['established', 'to_check']],
        ];
        foreach ($DB->request($base) as $r) {
            $p = Priority::compute($r, ['criticality' => (int) ($r['criticality'] ?? 0), 'exposure' => (int) ($r['exposure'] ?? 0)]);
            $data = ['cves_id' => (int) $r['plugin_vulnwatch_cves_id'], 'findings_items_id' => (int) $r['id'], 'itemtype' => $r['itemtype'],
                'items_id' => (int) $r['items_id'], 'priority' => $p['score']];
            if ($r['fstatus'] === 'established' && $p['level'] === 'P1'
                && self::record('new_p1', (int) $r['entities_id'], 'p1|' . $r['id'], $data + ['summary' => implode(', ', array_column($p['factors'], 2))], $silent)) {
                $n['new_p1']++;
            }
            if ($r['is_regression']
                && self::record('regression', (int) $r['entities_id'], 'reg|' . $r['id'] . '|' . ($r['date_regression'] ?? $r['date_first_seen'] ?? ''), $data + ['summary' => __('version vulnérable réapparue après correction', 'vulnwatch')], $silent)) {
                $n['regression']++;
            }
        }
        $n['kev_added'] = self::detectKevAdded($silent);
        // Toute CVE KEV est désormais « vue » : une future entrée sur un nouvel actif relève de new_p1
        $DB->update('glpi_plugin_vulnwatch_cves', ['kev_alerted' => 1], ['is_kev' => 1, 'kev_alerted' => 0]);
        if ($silent) {
            Config::set(['alerts_initialized' => '1']);
        }
        return $n;
    }

    /**
     * CVE entrées au catalogue KEV depuis la dernière détection : une alerte par ligne qui la porte, même quand
     * elle n'est pas la CVE de tête de la ligne (une version porte toutes ses CVE). Seulement quand la faille est
     * établie sur cette version : un « à vérifier » ne doit pas déclencher d'envoi en masse.
     */
    private static function detectKevAdded(bool $silent): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $new = array_map('intval', array_column(iterator_to_array($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_plugin_vulnwatch_cves',
            'WHERE' => ['is_kev' => 1, 'kev_alerted' => 0]]), false), 'id'));
        $count = 0;
        $qn = static fn(string $c) => $DB->quoteName($c);
        foreach (array_chunk($new, 200) as $chunk) {
            $rows = [];
            // Logiciels : résultat de cette CVE sur la version de la ligne
            foreach ($DB->request([
                'SELECT' => ['i.id', 'i.entities_id', 'i.itemtype', 'i.items_id', 'f.plugin_vulnwatch_cves_id AS kev_cve', 'c.kev_due_date', 'c.cvss_score', 'c.cvss_version', 'c.severity',
                    'c.is_kev', 'c.epss_score', 'c.epss_percentile', 'ctx.criticality', 'ctx.exposure', 'i.is_hint'],
                'FROM' => 'glpi_plugin_vulnwatch_findings AS f',
                'INNER JOIN' => [
                    'glpi_plugin_vulnwatch_findings_items AS i' => ['ON' => ['i' => 'softwareversions_id', 'f' => 'softwareversions_id']],
                    'glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['f' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
                ],
                'LEFT JOIN' => ['glpi_plugin_vulnwatch_assetcontexts AS ctx' => ['ON' => ['ctx' => 'items_id', 'i' => 'items_id', ['AND' => ['ctx.itemtype' => new \Glpi\DBAL\QueryExpression($qn('i.itemtype'))]]]]],
                'WHERE' => ['f.plugin_vulnwatch_cves_id' => $chunk, 'f.status' => 'established', 'NOT' => ['f.source' => 'msrc'], 'i.track_key' => ['LIKE', 'sv:%'],
                    'i.state' => 'active', 'i.plugin_vulnwatch_exceptions_id' => 0,
                    new \Glpi\DBAL\QueryExpression('FIND_IN_SET(' . $qn('f.plugin_vulnwatch_cves_id') . ', ' . $qn('i.cve_list') . ')')],
            ]) as $r) {
                $rows[] = $r;
            }
            // Windows : une ligne par poste, établie quand la build est connue
            foreach ($DB->request([
                'SELECT' => ['i.id', 'i.entities_id', 'i.itemtype', 'i.items_id', 'i.cve_list', 'ctx.criticality', 'ctx.exposure'],
                'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
                'INNER JOIN' => ['glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
                'LEFT JOIN' => ['glpi_plugin_vulnwatch_assetcontexts AS ctx' => ['ON' => ['ctx' => 'items_id', 'i' => 'items_id', ['AND' => ['ctx.itemtype' => new \Glpi\DBAL\QueryExpression($qn('i.itemtype'))]]]]],
                'WHERE' => ['i.track_key' => 'win', 'f.status' => 'established', 'i.state' => 'active', 'i.plugin_vulnwatch_exceptions_id' => 0,
                    ['OR' => array_map(static fn($pk) => [new \Glpi\DBAL\QueryExpression('FIND_IN_SET(' . (int) $pk . ', ' . $qn('i.cve_list') . ')')], $chunk)]],
            ]) as $r) {
                foreach (array_intersect(array_map('intval', explode(',', (string) $r['cve_list'])), $chunk) as $pk) {
                    $c = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['id' => $pk]])->current();
                    $rows[] = $r + ['kev_cve' => $pk, 'kev_due_date' => $c['kev_due_date'], 'cvss_score' => $c['cvss_score'], 'cvss_version' => $c['cvss_version'],
                        'severity' => $c['severity'], 'is_kev' => 1, 'epss_score' => $c['epss_score'], 'epss_percentile' => $c['epss_percentile'], 'is_hint' => 0];
                }
            }
            foreach ($rows as $r) {
                $p = Priority::compute($r, ['criticality' => (int) ($r['criticality'] ?? 0), 'exposure' => (int) ($r['exposure'] ?? 0)]);
                if (self::record('kev_added', (int) $r['entities_id'], 'kev|' . $r['kev_cve'] . '|' . $r['id'],
                    ['cves_id' => (int) $r['kev_cve'], 'findings_items_id' => (int) $r['id'], 'itemtype' => $r['itemtype'], 'items_id' => (int) $r['items_id'], 'priority' => $p['score'],
                        'summary' => 'exploitation active confirmée par la CISA' . ($r['kev_due_date'] ? ' (échéance fédérale ' . $r['kev_due_date'] . ')' : '')], $silent)) {
                    $count++;
                }
            }
        }
        return $count;
    }

    /**
     * Envoie les alertes en attente : une notification par entité et par type.
     * @return array{notified:int, events:int}
     */
    public static function notifyPending(): array
    {
        /** @var \DBmysql $DB */
        global $DB, $CFG_GLPI;
        $groups = [];
        foreach ($DB->request(['FROM' => self::TABLE, 'WHERE' => ['date_notified' => null], 'ORDER' => ['priority_score DESC', 'id ASC']]) as $a) {
            $groups[(int) $a['entities_id'] . '|' . $a['type']][] = $a;
        }
        $events = $notified = 0;
        foreach ($groups as $k => $alerts) {
            [$entity, $type] = explode('|', $k, 2);
            $first = new self();
            if (!$first->getFromDB((int) $alerts[0]['id'])) {
                continue;
            }
            $ids = array_map(static fn($a) => (int) $a['id'], $alerts);
            if ($CFG_GLPI['use_notifications'] ?? false) {
                NotificationEvent::raiseEvent($type, $first, ['alerts' => $ids, 'entities_id' => (int) $entity]);
                $events++;
            }
            // Même sans notification active, l'alerte reste visible dans le tableau de bord
            $DB->update(self::TABLE, ['date_notified' => date('Y-m-d H:i:s')], ['id' => $ids]);
            $notified += count($ids);
        }
        return ['notified' => $notified, 'events' => $events];
    }

    /** Notifications et modèle par défaut (courriel + notification dans GLPI), créés une seule fois. */
    public static function installNotifications(): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        if ($DB->request(['COUNT' => 'c', 'FROM' => 'glpi_notificationtemplates', 'WHERE' => ['itemtype' => self::class]])->current()['c'] > 0) {
            return;
        }
        $now = date('Y-m-d H:i:s');
        $DB->insert('glpi_notificationtemplates', ['name' => 'VulnWatch – alertes', 'itemtype' => self::class, 'date_creation' => $now, 'date_mod' => $now,
            'comment' => __('Modèle créé par le plugin VulnWatch', 'vulnwatch')]);
        $templateId = (int) $DB->insertId();
        $html = '<p>##vulnwatch.intro##</p>'
            . '<table border="1" cellpadding="4" style="border-collapse:collapse">'
            . '<tr><th>' . __('Priorité', 'vulnwatch') . '</th><th>CVE</th><th>' . __('Actif', 'vulnwatch') . '</th><th>' . __('Logiciel', 'vulnwatch') . '</th><th>' . __('Détail', 'vulnwatch') . '</th></tr>'
            . '##FOREACHalerts##<tr><td>##alert.priority##</td><td><a href="##alert.cveurl##">##alert.cve##</a></td><td>##alert.asset##</td><td>##alert.software##</td><td>##alert.summary##</td></tr>##ENDFOREACHalerts##'
            . '</table><p><a href="##vulnwatch.url##">' . __('Ouvrir VulnWatch', 'vulnwatch') . '</a> ' . __('— entité ##vulnwatch.entity##', 'vulnwatch') . '</p>';
        $text = "##vulnwatch.intro##\n\n##FOREACHalerts##- [##alert.priority##] ##alert.cve## — ##alert.asset## — ##alert.software## — ##alert.summary##\n##ENDFOREACHalerts##\n##vulnwatch.url##";
        $DB->insert('glpi_notificationtemplatetranslations', ['notificationtemplates_id' => $templateId, 'language' => '',
            'subject' => '[VulnWatch] ##vulnwatch.title## (##vulnwatch.count##) – ##vulnwatch.entity##', 'content_text' => $text, 'content_html' => $html]);

        // Destinataires par défaut : administrateur GLPI, administrateur de l'entité,
        // et les profils qui administrent VulnWatch (utile pour les notifications dans GLPI)
        $profiles = array_column(iterator_to_array($DB->request(['SELECT' => 'profiles_id', 'FROM' => 'glpi_profilerights',
            'WHERE' => ['name' => 'plugin_vulnwatch_config', 'rights' => ['&', UPDATE]]]), false), 'profiles_id');
        foreach (self::events() as $event => $label) {
            $DB->insert('glpi_notifications', ['name' => 'VulnWatch : ' . $label, 'entities_id' => 0, 'itemtype' => self::class, 'event' => $event,
                'is_recursive' => 1, 'is_active' => 1, 'date_creation' => $now, 'date_mod' => $now,
                'comment' => __('Créée par VulnWatch. Destinataires et modes modifiables dans Configuration > Notifications.', 'vulnwatch')]);
            $nid = (int) $DB->insertId();
            foreach ([Notification_NotificationTemplate::MODE_MAIL, Notification_NotificationTemplate::MODE_AJAX] as $mode) {
                $DB->insert('glpi_notifications_notificationtemplates', ['notifications_id' => $nid, 'mode' => $mode, 'notificationtemplates_id' => $templateId]);
            }
            foreach ([Notification::GLOBAL_ADMINISTRATOR, Notification::ENTITY_ADMINISTRATOR] as $who) {
                $DB->insert('glpi_notificationtargets', ['notifications_id' => $nid, 'type' => Notification::USER_TYPE, 'items_id' => $who]);
            }
            foreach ($profiles as $pid) {
                $DB->insert('glpi_notificationtargets', ['notifications_id' => $nid, 'type' => Notification::PROFILE_TYPE, 'items_id' => (int) $pid]);
            }
        }
    }

    public static function uninstallNotifications(): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        foreach ($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_notifications', 'WHERE' => ['itemtype' => self::class]]) as $n) {
            $DB->delete('glpi_notifications_notificationtemplates', ['notifications_id' => $n['id']]);
            $DB->delete('glpi_notificationtargets', ['notifications_id' => $n['id']]);
        }
        $DB->delete('glpi_notifications', ['itemtype' => self::class]);
        foreach ($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_notificationtemplates', 'WHERE' => ['itemtype' => self::class]]) as $t) {
            $DB->delete('glpi_notificationtemplatetranslations', ['notificationtemplates_id' => $t['id']]);
        }
        $DB->delete('glpi_notificationtemplates', ['itemtype' => self::class]);
        $DB->delete('glpi_queuednotifications', ['itemtype' => self::class]);
    }

    /** Dernières alertes visibles dans le périmètre de la session. @return list<array<string,mixed>> */
    public static function recent(int $limit = 20): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        return iterator_to_array($DB->request(['SELECT' => ['a.*', 'c.cve_id'], 'FROM' => self::TABLE . ' AS a',
            'LEFT JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['a' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]],
            'WHERE' => [Ui::entityCriteria('a')], 'ORDER' => 'a.id DESC', 'LIMIT' => $limit]), false);
    }
}
