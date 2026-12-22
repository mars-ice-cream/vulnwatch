<?php

namespace GlpiPlugin\Vulnwatch;

use GlpiPlugin\Vulnwatch\Matching\Analyzer;

/**
 * Entretien de la base : rien ne s'accumule sans fin.
 *
 * Action automatique vulnwatchMaintenance (une fois par semaine, la nuit) :
 * 1. résultats inutiles (non affectés, non évalués dus à l'écriture des versions, versions supprimées) ;
 * 2. historique clos des actifs au-delà de la durée de conservation (sauf acceptation de risque) ;
 * 3. alertes envoyées, bulletins de veille traités, journal des décisions au-delà de leur durée ;
 * 4. reconstruction des tables dont la place libre est importante : un DELETE ne rend pas la place
 *    sur le disque (InnoDB), seule la reconstruction le fait.
 */
final class Maintenance
{
    public const TABLES_PREFIX = 'glpi_plugin_vulnwatch_';

    /** @return array<string,int|string> */
    public static function run(int $seconds = 1800, ?callable $progress = null): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $say = static fn(string $m) => $progress !== null ? $progress($m) : null;
        $start = time();
        $stats = [];

        $say('Résultats inutiles…');
        $stats['purged_findings'] = Analyzer::purge(max(60, $seconds - 120));

        $months = static fn(string $k, int $def) => max(1, (int) (Config::get($k) ?: $def));
        $before = static fn(int $m) => date('Y-m-d H:i:s', strtotime("-$m months"));

        // Historique clos des actifs (corrigé, clos, désinstallé…). Gardé : rattachements actifs ou non
        // vérifiés, ceux qui portent une acceptation de risque.
        $say('Historique clos…');
        $limit = $before($months('retention_history_months', 13));
        $stats['history'] = self::deleteInChunks('findings_items', [
            'NOT' => ['state' => ['active', 'unverified']],
            'plugin_vulnwatch_exceptions_id' => 0,
            'OR' => [['date_fixed' => ['<', $limit]], ['AND' => ['date_fixed' => null, 'date_last_seen' => ['<', $limit]]]],
        ]);

        // Alertes déjà envoyées
        $say('Alertes envoyées…');
        // Seulement si le rattachement n'est plus actif : l'alerte sert aussi à ne pas renvoyer la même notification
        $limit = $before($months('retention_alerts_months', 6));
        $stats['alerts'] = 0;
        do {
            $ids = array_column(iterator_to_array($DB->request(['SELECT' => 'a.id', 'FROM' => self::TABLES_PREFIX . 'alerts AS a',
                'LEFT JOIN' => [self::TABLES_PREFIX . 'findings_items AS i' => ['ON' => ['i' => 'id', 'a' => 'plugin_vulnwatch_findings_items_id']]],
                'WHERE' => ['NOT' => ['a.date_notified' => null], 'a.date_notified' => ['<', $limit],
                    'OR' => [['i.id' => null], ['NOT' => ['i.state' => ['active', 'unverified']]]]], 'LIMIT' => 5000]), false), 'id');
            foreach (array_chunk($ids, 1000) as $chunk) {
                $DB->delete(self::TABLES_PREFIX . 'alerts', ['id' => $chunk]);
            }
            $stats['alerts'] += count($ids);
        } while (count($ids) === 5000);

        // Bulletins de veille traités (pas ceux qui attendent une relecture)
        $say('Bulletins de veille…');
        $limit = $before($months('retention_bulletins_months', 12));
        $ids = array_column(iterator_to_array($DB->request(['SELECT' => 'id', 'FROM' => self::TABLES_PREFIX . 'bulletins',
            'WHERE' => ['date_creation' => ['<', $limit], 'NOT' => ['review_status' => 'to_review']]]), false), 'id');
        foreach (array_chunk($ids, 1000) as $chunk) {
            $DB->delete(self::TABLES_PREFIX . 'cves_bulletins', ['plugin_vulnwatch_bulletins_id' => $chunk]);
            $DB->delete(self::TABLES_PREFIX . 'bulletins', ['id' => $chunk]);
        }
        $stats['bulletins'] = count($ids);

        // Journal des décisions (traçabilité : 3 ans par défaut)
        $say('Journal des décisions…');
        $stats['decision_logs'] = self::deleteInChunks('decisionlogs', ['date_creation' => ['<', $before($months('retention_logs_months', 36))]]);

        // Résultats devenus sans rattachement après l'effacement de l'historique
        if ($stats['history'] > 0) {
            $stats['purged_findings'] += self::deleteOrphanFindings();
        }

        // Reconstruction des tables avec beaucoup de place libre
        $stats['optimized'] = '';
        if (Config::get('maintenance_optimize') !== '0') {
            foreach (self::sizes() as $t) {
                if (time() - $start > $seconds) {
                    break;
                }
                if ($t['free_mb'] >= 50 && $t['free_mb'] >= 0.2 * ($t['data_mb'] + $t['index_mb'])) {
                    $say("OPTIMIZE TABLE {$t['table']}…");
                    $DB->doQuery('OPTIMIZE TABLE ' . $DB->quoteName($t['table']));
                    $stats['optimized'] .= ($stats['optimized'] === '' ? '' : ',') . substr($t['table'], strlen(self::TABLES_PREFIX));
                }
            }
        }
        Config::set(['maintenance_last_run' => date('Y-m-d H:i:s'), 'maintenance_last_stats' => json_encode($stats)]);
        Logger::log('Maintenance : ' . json_encode($stats));
        return $stats;
    }

    /** Taille des tables du plugin (Mo), de la plus lourde à la plus légère. @return list<array{table:string,rows:int,data_mb:float,index_mb:float,free_mb:float}> */
    public static function sizes(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $out = [];
        foreach ($DB->request(['SELECT' => ['table_name AS t', 'table_rows AS r', 'data_length AS d', 'index_length AS i', 'data_free AS f'],
            'FROM' => 'information_schema.tables',
            'WHERE' => ['table_schema' => $DB->dbdefault, 'table_name' => ['LIKE', self::TABLES_PREFIX . '%']]]) as $r) {
            $out[] = ['table' => (string) $r['t'], 'rows' => (int) $r['r'], 'data_mb' => round((int) $r['d'] / 1048576, 1),
                'index_mb' => round((int) $r['i'] / 1048576, 1), 'free_mb' => round((int) $r['f'] / 1048576, 1)];
        }
        usort($out, static fn($a, $b) => ($b['data_mb'] + $b['index_mb']) <=> ($a['data_mb'] + $a['index_mb']));
        return $out;
    }

    private static function deleteInChunks(string $table, array $where): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $total = 0;
        do {
            $ids = array_column(iterator_to_array($DB->request(['SELECT' => 'id', 'FROM' => self::TABLES_PREFIX . $table, 'WHERE' => $where, 'LIMIT' => 5000]), false), 'id');
            foreach (array_chunk($ids, 1000) as $chunk) {
                $DB->delete(self::TABLES_PREFIX . $table, ['id' => $chunk]);
            }
            $total += count($ids);
        } while (count($ids) === 5000);
        return $total;
    }

    /** Résultats clos (non affecté, rejeté) qui n'ont plus aucun rattachement. */
    private static function deleteOrphanFindings(): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $total = 0;
        do {
            $ids = array_column(iterator_to_array($DB->request(['SELECT' => 'f.id', 'FROM' => self::TABLES_PREFIX . 'findings AS f',
                'LEFT JOIN' => [self::TABLES_PREFIX . 'findings_items AS i' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
                'WHERE' => ['i.id' => null, 'f.status' => ['not_affected', 'rejected'], 'NOT' => ['f.source' => 'msrc']], 'LIMIT' => 5000]), false), 'id');
            foreach (array_chunk($ids, 1000) as $chunk) {
                $DB->delete(self::TABLES_PREFIX . 'findings', ['id' => $chunk]);
            }
            $total += count($ids);
        } while (count($ids) === 5000);
        return $total;
    }
}
