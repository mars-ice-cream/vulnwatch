<?php

namespace GlpiPlugin\Vulnwatch;

/**
 * Requêtes de restitution. Toutes appliquent la restriction d'entités de la session :
 * listes, fiches, compteurs et exports passent par ici.
 */
final class Report
{
    /** @return list<array<string,mixed>> */
    public static function items(array $where = [], int $limit = 2000, bool $restrict = true): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        if ($restrict) {
            $where[] = Ui::entityCriteria('i');
        }
        $rows = $DB->request([
            'SELECT' => [
                'i.*', 'f.status AS fstatus', 'f.confidence', 'f.version_found', 'f.fixed_version', 'f.rule_text', 'f.reasons', 'f.softwares_id', 'f.softwareversions_id',
                'f.date_eval', 'c.cve_id', 'c.cvss_score', 'c.cvss_version', 'c.severity', 'c.is_kev', 'c.kev_due_date', 'c.epss_score', 'c.epss_percentile', 'c.description', 'f.source',
                'exc.id AS exc_id', 'exc.reason AS exc_reason', 'exc.date_end AS exc_end', 'exc.users_id AS exc_user', 'exc.users_id_validator AS exc_validator', 'exc.date_creation AS exc_date',
                's.name AS software', 'f.product_label', 'm.vendor', 'm.product', 'm.status AS mstatus', 'ctx.criticality', 'ctx.exposure', 'camp.tickets_id',
            ],
            'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
            'INNER JOIN' => [
                'glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']],
                'glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['i' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
            ],
            'LEFT JOIN' => [
                'glpi_softwares AS s' => ['ON' => ['f' => 'softwares_id', 's' => 'id']],
                'glpi_plugin_vulnwatch_mappings AS m' => ['ON' => ['f' => 'plugin_vulnwatch_mappings_id', 'm' => 'id']],
                'glpi_plugin_vulnwatch_assetcontexts AS ctx' => ['ON' => ['ctx' => 'items_id', 'i' => 'items_id', ['AND' => ['ctx.itemtype' => new \Glpi\DBAL\QueryExpression($DB->quoteName('i.itemtype'))]]]],
                'glpi_plugin_vulnwatch_campaigns AS camp' => ['ON' => ['i' => 'plugin_vulnwatch_campaigns_id', 'camp' => 'id']],
                'glpi_plugin_vulnwatch_exceptions AS exc' => ['ON' => ['i' => 'plugin_vulnwatch_exceptions_id', 'exc' => 'id']],
            ],
            'WHERE' => $where,
            'LIMIT' => $limit,
        ]);
        $out = [];
        foreach ($rows as $r) {
            if (($r['software'] ?? null) === null && ($r['product_label'] ?? '') !== '') {
                $r['software'] = $r['product_label']; // résultat Windows (bulletin Microsoft) : pas de logiciel GLPI
            }
            // Une ligne = une version de logiciel sur un actif : la version à atteindre couvre toutes ses CVE
            if (!empty($r['target_version'])) {
                $r['fixed_version'] = $r['target_version'];
            }
            $r['priority'] = Priority::compute($r, ['criticality' => (int) ($r['criticality'] ?? 0), 'exposure' => (int) ($r['exposure'] ?? 0)]);
            $out[] = $r;
        }
        usort($out, static fn($a, $b) => [$b['priority']['score'], $b['confidence']] <=> [$a['priority']['score'], $a['confidence']]);
        return $out;
    }

    /** Critère « la ligne concerne cette CVE » (CVE de tête ou une des autres CVE de la version). */
    public static function cveCriteria(int $cvePk): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        return [new \Glpi\DBAL\QueryExpression('FIND_IN_SET(' . (int) $cvePk . ', ' . $DB->quoteName('i.cve_list') . ')')];
    }

    /** Compteurs par entité visible. @return array<int,array<string,int>> */
    public static function countsByEntity(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $out = [];
        $rows = $DB->request([
            'SELECT' => ['i.entities_id', 'i.state', 'f.status', 'i.is_regression', new \Glpi\DBAL\QueryExpression('(' . $DB->quoteName('i.plugin_vulnwatch_exceptions_id') . ' > 0) AS ' . $DB->quoteName('accepted')), 'COUNT' => 'i.id AS n'],
            'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
            'INNER JOIN' => ['glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
            'WHERE' => [Ui::entityCriteria('i')],
            'GROUPBY' => ['i.entities_id', 'i.state', 'f.status', 'i.is_regression', 'accepted'],
        ]);
        foreach ($rows as $r) {
            $e = (int) $r['entities_id'];
            $out[$e] ??= ['established' => 0, 'to_check' => 0, 'not_evaluated' => 0, 'fixed' => 0, 'unverified' => 0, 'regressions' => 0, 'closed' => 0, 'accepted' => 0];
            if ($r['state'] === 'active' && (int) $r['accepted'] === 1) {
                // Risque accepté : compté à part, plus dans les alertes à traiter
                $out[$e]['accepted'] += (int) $r['n'];
            } elseif ($r['state'] === 'active') {
                if (isset($out[$e][$r['status']])) {
                    $out[$e][$r['status']] += (int) $r['n'];
                }
                if ($r['is_regression']) {
                    $out[$e]['regressions'] += (int) $r['n'];
                }
            } elseif (isset($out[$e][$r['state']])) {
                $out[$e][$r['state']] += (int) $r['n'];
            } else {
                $out[$e]['closed'] += (int) $r['n'];
            }
        }
        return $out;
    }

    /**
     * Couverture réelle de l'analyse, restreinte aux entités visibles.
     * @return array{installed:int, mapped:int, unmapped:int, without_data:int, no_version:int, assets:int, stale_assets:int, never_inventoried:int}
     */
    public static function coverage(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $mapped = [];
        foreach ($DB->request(['SELECT' => ['name_norm', 'manufacturer_norm'], 'FROM' => 'glpi_plugin_vulnwatch_mappings', 'WHERE' => ['NOT' => ['status' => 'rejected']]]) as $m) {
            $mapped[$m['name_norm'] . '|' . $m['manufacturer_norm']] = true;
        }
        $res = ['installed' => 0, 'mapped' => 0, 'unmapped' => 0, 'without_data' => 0, 'no_version' => 0, 'assets' => 0, 'stale_assets' => 0, 'never_inventoried' => 0];
        $rows = $DB->request([
            'SELECT' => ['glpi_softwares.name', 'glpi_manufacturers.name AS manufacturer', 'glpi_softwareversions.name AS version'],
            'DISTINCT' => true,
            'FROM' => 'glpi_items_softwareversions',
            'INNER JOIN' => [
                'glpi_softwareversions' => ['ON' => ['glpi_items_softwareversions' => 'softwareversions_id', 'glpi_softwareversions' => 'id']],
                'glpi_softwares' => ['ON' => ['glpi_softwareversions' => 'softwares_id', 'glpi_softwares' => 'id']],
            ],
            'LEFT JOIN' => ['glpi_manufacturers' => ['ON' => ['glpi_softwares' => 'manufacturers_id', 'glpi_manufacturers' => 'id']]],
            'WHERE' => Inventory::activeLinkCriteria() + [Ui::entityCriteria('glpi_items_softwareversions')],
        ]);
        foreach ($rows as $r) {
            $res['installed']++;
            $nameNorm = Matching\Normalizer::softwareName((string) $r['name']);
            $k = $nameNorm . '|' . Matching\Normalizer::manufacturer((string) $r['manufacturer']);
            if (isset($mapped[$k])) {
                $res['mapped']++;
            } elseif (Matching\Dictionary::knownWithoutData($nameNorm) !== null) {
                $res['without_data']++; // pilotes, runtimes, correctifs KB, logiciels de gestion sans données publiques
            } else {
                $res['unmapped']++;
            }
            if (!Matching\VersionComparator::isComparable((string) $r['version'])) {
                $res['no_version']++;
            }
        }
        foreach (Inventory::SOFTWARE_ITEMTYPES as $it) {
            $t = getTableForItemType($it);
            foreach ($DB->request(['SELECT' => ['last_inventory_update'], 'FROM' => $t, 'WHERE' => ['is_deleted' => 0, 'is_template' => 0, Ui::entityCriteria($t)]]) as $a) {
                $res['assets']++;
                if ($a['last_inventory_update'] === null) {
                    $res['never_inventoried']++;
                } elseif (Inventory::isStale($a['last_inventory_update'])) {
                    $res['stale_assets']++;
                }
            }
        }
        return $res;
    }

    /**
     * Données du tableau de bord par agrégats SQL : quelques centaines de lignes au lieu d'une ligne
     * par (actif, CVE), pour rester rapide sur un gros parc. Alertes ouvertes, hors risques acceptés.
     * @return array{p1:int, p1_assets:int, kev_cves:int, to_check:int, regressions:int, by_entity:array<int,array{p1:int,open:int}>, groups:list<array<string,mixed>>, total_groups:int}
     */
    public static function dashboard(int $top = 12): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $qn = static fn(string $c) => $DB->quoteName($c);
        $base = [
            'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
            'INNER JOIN' => [
                'glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']],
                'glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['i' => 'plugin_vulnwatch_cves_id', 'c' => 'id']],
            ],
            'LEFT JOIN' => [
                'glpi_plugin_vulnwatch_assetcontexts AS ctx' => ['ON' => ['ctx' => 'items_id', 'i' => 'items_id', ['AND' => ['ctx.itemtype' => new \Glpi\DBAL\QueryExpression($qn('i.itemtype'))]]]],
            ],
            'WHERE' => ['i.state' => 'active', 'f.status' => ['established', 'to_check'], 'i.plugin_vulnwatch_exceptions_id' => 0, Ui::entityCriteria('i')],
        ];
        $cols = ['i.plugin_vulnwatch_cves_id', 'f.status', 'f.confidence', 'i.is_regression', 'i.entities_id', 'ctx.criticality', 'ctx.exposure',
            'c.cve_id', 'c.cvss_score', 'c.cvss_version', 'c.severity', 'c.is_kev', 'c.kev_due_date', 'c.epss_score', 'c.epss_percentile', 'i.is_hint'];
        $out = ['p1' => 0, 'p1_assets' => 0, 'kev_cves' => 0, 'to_check' => 0, 'hints' => 0, 'not_evaluated' => 0, 'regressions' => 0, 'by_entity' => [], 'groups' => [], 'total_groups' => 0];
        $cves = [];
        $p1Cves = [];
        foreach ($DB->request($base + ['SELECT' => array_merge($cols, ['COUNT' => 'i.id AS n']), 'GROUPBY' => $cols]) as $r) {
            $n = (int) $r['n'];
            if ($r['status'] === 'not_evaluated') {
                // Non évalué (version inconnue ou critère non comparable) : hors alertes actives, compté à part
                $out['not_evaluated'] += $n;
                continue;
            }
            $prio = Priority::compute($r, ['criticality' => (int) ($r['criticality'] ?? 0), 'exposure' => (int) ($r['exposure'] ?? 0)]);
            $isP1 = $r['status'] === 'established' && $prio['level'] === 'P1';
            $e = (int) $r['entities_id'];
            $out['by_entity'][$e] ??= ['p1' => 0, 'open' => 0];
            $out['by_entity'][$e]['open'] += $n;
            if ($isP1) {
                $out['p1'] += $n;
                $out['by_entity'][$e]['p1'] += $n;
                $p1Cves[(int) $r['plugin_vulnwatch_cves_id']] = true;
            }
            if (!empty($r['is_hint'])) {
                $out['hints'] += $n; // indices : comptés à part, pas dans « à vérifier »
            } elseif ($r['status'] === 'to_check') {
                $out['to_check'] += $n;
            }
            if ($r['is_regression']) {
                $out['regressions'] += $n;
            }
            $k = (int) $r['plugin_vulnwatch_cves_id'];
            $g = &$cves[$k];
            $g ??= ['cve' => $r + ['plugin_vulnwatch_cves_id' => $k], 'max' => $prio, 'count' => ['established' => 0, 'to_check' => 0, 'not_evaluated' => 0], 'entities' => [], 'assets' => 0, 'software' => []];
            if ($prio['score'] > $g['max']['score']) {
                $g['max'] = $prio;
            }
            $g['count'][$r['status']] += $n;
            $g['entities'][$e] = true;
            unset($g);
        }
        $out['kev_cves'] = count(array_filter($cves, static fn($g) => !empty($g['cve']['is_kev'])));
        if ($cves === []) {
            return $out;
        }
        // Actifs distincts par CVE
        foreach ($DB->request($base + ['SELECT' => ['i.plugin_vulnwatch_cves_id', new \Glpi\DBAL\QueryExpression('COUNT(DISTINCT ' . $qn('i.itemtype') . ', ' . $qn('i.items_id') . ') AS ' . $qn('a'))],
            'GROUPBY' => ['i.plugin_vulnwatch_cves_id']]) as $r) {
            $cves[(int) $r['plugin_vulnwatch_cves_id']]['assets'] = (int) $r['a'];
        }
        // Actifs distincts en P1 : seulement sur les CVE qui ont au moins une ligne P1
        if ($p1Cves !== []) {
            $seen = [];
            $w = $base;
            $w['WHERE']['i.plugin_vulnwatch_cves_id'] = array_keys($p1Cves);
            $w['WHERE']['f.status'] = 'established';
            foreach ($DB->request($w + ['SELECT' => array_merge(['i.itemtype', 'i.items_id'], array_slice($cols, 4))]) as $r) {
                if (Priority::compute($r, ['criticality' => (int) ($r['criticality'] ?? 0), 'exposure' => (int) ($r['exposure'] ?? 0)])['level'] === 'P1') {
                    $seen[$r['itemtype'] . '|' . $r['items_id']] = true;
                }
            }
            $out['p1_assets'] = count($seen);
        }
        $groups = array_values($cves);
        usort($groups, static fn($a, $b) => [$b['max']['score'], $b['assets']] <=> [$a['max']['score'], $a['assets']]);
        $out['total_groups'] = count($groups);
        $groups = array_slice($groups, 0, $top);
        // Logiciels concernés, pour les CVE affichées seulement
        $ids = array_map(static fn($g) => (int) $g['cve']['plugin_vulnwatch_cves_id'], $groups);
        $soft = [];
        $w = $base;
        $w['WHERE']['i.plugin_vulnwatch_cves_id'] = $ids;
        $w['LEFT JOIN']['glpi_softwares AS s'] = ['ON' => ['f' => 'softwares_id', 's' => 'id']];
        foreach ($DB->request($w + ['SELECT' => ['i.plugin_vulnwatch_cves_id', 's.name', 'f.product_label', 'f.version_found'], 'DISTINCT' => true, 'LIMIT' => 2000]) as $r) {
            $soft[(int) $r['plugin_vulnwatch_cves_id']][trim(($r['name'] ?? $r['product_label'] ?? '') . ' ' . $r['version_found'])] = true;
        }
        foreach ($groups as &$g) {
            $g['software'] = $soft[(int) $g['cve']['plugin_vulnwatch_cves_id']] ?? [];
        }
        unset($g);
        $out['groups'] = $groups;
        return $out;
    }

    /** Couverture, mémorisée 10 minutes par périmètre d'entités (coûteuse sur un gros parc). */
    public static function coverageCached(): array
    {
        /** @var \Psr\SimpleCache\CacheInterface $GLPI_CACHE */
        global $GLPI_CACHE;
        $key = 'vulnwatch_coverage_' . md5(json_encode([$_SESSION['glpiactiveentities'] ?? [], Config::getInt('stale_days')]));
        try {
            $hit = $GLPI_CACHE?->get($key);
            if (is_array($hit)) {
                return $hit;
            }
        } catch (\Throwable) {
        }
        $cov = self::coverage();
        try {
            $GLPI_CACHE?->set($key, $cov, new \DateInterval('PT10M'));
        } catch (\Throwable) {
        }
        return $cov;
    }
}
