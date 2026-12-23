<?php

namespace GlpiPlugin\Vulnwatch;

/**
 * Indicateurs de pilotage, restreints aux entités visibles :
 * délai de correction par priorité, P1 ouvertes depuis trop longtemps par client,
 * évolution mois par mois. La priorité utilisée est la priorité actuelle de chaque alerte.
 */
final class Stats
{
    /** @return list<array<string,mixed>> rattachements (hors non évalués), avec priorité calculée */
    public static function rows(?int $entityId = null): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $where = [Ui::entityCriteria('i'), 'f.status' => ['established', 'to_check']];
        if ($entityId !== null) {
            $where['i.entities_id'] = $entityId;
        }
        $out = [];
        foreach ($DB->request([
            'SELECT' => ['i.id', 'i.entities_id', 'i.state', 'i.date_first_seen', 'i.date_fixed', 'i.fix_kind', 'i.plugin_vulnwatch_exceptions_id',
                'f.status AS fstatus', 'f.confidence', 'c.cvss_score', 'c.cvss_version', 'c.severity', 'c.is_kev', 'c.kev_due_date', 'c.epss_score', 'c.epss_percentile',
                'ctx.criticality', 'ctx.exposure', 'i.is_hint'],
            'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
            'INNER JOIN' => [
                'glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']],
                'glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['i' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
            ],
            'LEFT JOIN' => [
                'glpi_plugin_vulnwatch_assetcontexts AS ctx' => ['ON' => ['ctx' => 'items_id', 'i' => 'items_id', ['AND' => ['ctx.itemtype' => new \Glpi\DBAL\QueryExpression($DB->quoteName('i.itemtype'))]]]],
            ],
            'WHERE' => $where,
        ]) as $r) {
            $r['level'] = Priority::compute($r, ['criticality' => (int) ($r['criticality'] ?? 0), 'exposure' => (int) ($r['exposure'] ?? 0)])['level'];
            $out[] = $r;
        }
        return $out;
    }

    /**
     * Délai de correction constaté (première détection → correction observée), par priorité,
     * sur les corrections des $months derniers mois. Les disparitions par rejet d'association sont exclues.
     * @return array<string,array{count:int, avg:?float, median:?float}>
     */
    public static function fixDelays(array $rows, int $months = 12): array
    {
        $since = date('Y-m-d', strtotime('-' . $months . ' months'));
        $d = ['P1' => [], 'P2' => [], 'P3' => [], 'P4' => []];
        foreach ($rows as $r) {
            if ($r['state'] !== 'fixed' || !$r['date_fixed'] || !$r['date_first_seen'] || $r['date_fixed'] < $since || $r['fix_kind'] === 'mapping_rejected') {
                continue;
            }
            $d[$r['level']][] = max(0, (strtotime($r['date_fixed']) - strtotime($r['date_first_seen'])) / DAY_TIMESTAMP);
        }
        $out = [];
        foreach ($d as $lvl => $v) {
            sort($v);
            $n = count($v);
            $out[$lvl] = ['count' => $n, 'avg' => $n ? array_sum($v) / $n : null,
                'median' => $n ? ($n % 2 ? $v[intdiv($n, 2)] : ($v[$n / 2 - 1] + $v[$n / 2]) / 2) : null];
        }
        return $out;
    }

    /**
     * Par client : alertes ouvertes, P1 ouvertes, P1 ouvertes depuis plus de $days jours, risques acceptés.
     * @return array<int,array{open:int, p1:int, p1_old:int, oldest_p1:?int, accepted:int, fixed_12m:int}>
     */
    public static function byEntity(array $rows, int $days): array
    {
        $limit = time() - $days * DAY_TIMESTAMP;
        $since = date('Y-m-d', strtotime('-12 months'));
        $out = [];
        foreach ($rows as $r) {
            $e = (int) $r['entities_id'];
            $out[$e] ??= ['open' => 0, 'p1' => 0, 'p1_old' => 0, 'oldest_p1' => null, 'accepted' => 0, 'fixed_12m' => 0];
            if ($r['state'] === 'active') {
                if ((int) $r['plugin_vulnwatch_exceptions_id'] > 0) {
                    $out[$e]['accepted']++;
                    continue;
                }
                $out[$e]['open']++;
                if ($r['level'] === 'P1') {
                    $out[$e]['p1']++;
                    $first = $r['date_first_seen'] ? strtotime($r['date_first_seen']) : time();
                    if ($first <= $limit) {
                        $out[$e]['p1_old']++;
                    }
                    $age = (int) floor((time() - $first) / DAY_TIMESTAMP);
                    $out[$e]['oldest_p1'] = max($out[$e]['oldest_p1'] ?? 0, $age);
                }
            } elseif ($r['state'] === 'fixed' && $r['date_fixed'] >= $since && $r['fix_kind'] !== 'mapping_rejected') {
                $out[$e]['fixed_12m']++;
            }
        }
        uasort($out, static fn($a, $b) => [$b['p1_old'], $b['p1'], $b['open']] <=> [$a['p1_old'], $a['p1'], $a['open']]);
        return $out;
    }

    /**
     * Évolution mensuelle : nouvelles détections, corrections, et stock ouvert en fin de mois
     * (reconstitué à partir des dates de détection et de correction).
     * @return list<array{month:string, new:int, fixed:int, open:int, open_p1:int}>
     */
    public static function monthly(array $rows, int $months = 12): array
    {
        $out = [];
        for ($k = $months - 1; $k >= 0; $k--) {
            $m = date('Y-m', strtotime(date('Y-m-01') . ' -' . $k . ' months'));
            $out[$m] = ['month' => $m, 'new' => 0, 'fixed' => 0, 'open' => 0, 'open_p1' => 0];
        }
        foreach ($rows as $r) {
            if (!$r['date_first_seen']) {
                continue;
            }
            $fm = substr($r['date_first_seen'], 0, 7);
            if (isset($out[$fm])) {
                $out[$fm]['new']++;
            }
            $fixedAt = in_array($r['state'], ['fixed', 'closed', 'out_of_scope'], true) ? ($r['date_fixed'] ?: null) : null;
            if ($fixedAt && isset($out[substr($fixedAt, 0, 7)]) && $r['state'] === 'fixed') {
                $out[substr($fixedAt, 0, 7)]['fixed']++;
            }
            foreach ($out as $m => &$o) {
                $end = date('Y-m-t 23:59:59', strtotime($m . '-01'));
                if ($r['date_first_seen'] <= $end && ($fixedAt === null || $fixedAt > $end) && !in_array($r['state'], ['closed', 'out_of_scope'], true)) {
                    $o['open']++;
                    if ($r['level'] === 'P1') {
                        $o['open_p1']++;
                    }
                }
            }
            unset($o);
        }
        return array_values($out);
    }

    /** Entités visibles par la session, pour le choix du client à exporter. @return array<int,string> */
    public static function visibleEntities(): array
    {
        $out = [];
        foreach ($_SESSION['glpiactiveentities'] ?? [] as $id) {
            $out[(int) $id] = \Dropdown::getDropdownName('glpi_entities', (int) $id);
        }
        asort($out);
        return $out;
    }
}
