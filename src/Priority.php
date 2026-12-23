<?php

namespace GlpiPlugin\Vulnwatch;

/**
 * Priorité de traitement, à critères visibles. La confiance de détection est volontairement
 * exclue du calcul : elle est affichée à part pour distinguer urgence et fiabilité.
 */
final class Priority
{
    /**
     * @param array<string,mixed> $cve ligne de glpi_plugin_vulnwatch_cves
     * @param array{criticality?:int, exposure?:int} $asset
     * @return array{score:int, level:string, factors:list<array{0:string,1:int,2:string}>}
     */
    public static function compute(array $cve, array $asset = []): array
    {
        // Le résultat ne dépend que de quelques champs : mémorisé (des dizaines de milliers de lignes sur un gros parc)
        static $memo = [];
        $key = implode('|', [$cve['cvss_score'] ?? '', $cve['cvss_version'] ?? '', $cve['severity'] ?? '', empty($cve['is_kev']) ? 0 : 1, $cve['kev_due_date'] ?? '',
            $cve['epss_score'] ?? '', $cve['epss_percentile'] ?? '', (int) ($asset['criticality'] ?? 0), (int) ($asset['exposure'] ?? 0), empty($cve['is_hint']) ? 0 : 1, self::lowConfidence($cve) ? 1 : 0, (($cve['fstatus'] ?? $cve['status'] ?? null) === 'not_evaluated') ? 1 : 0]);
        if (isset($memo[$key])) {
            return $memo[$key];
        }
        if (count($memo) > 50000) {
            $memo = [];
        }
        return $memo[$key] = self::computeUncached($cve, $asset);
    }

    /** Résultat « à vérifier » dont la confiance est faible (moins de 60 %). */
    private static function lowConfidence(array $cve): bool
    {
        $status = $cve['fstatus'] ?? $cve['status'] ?? null;
        return $status === 'to_check' && isset($cve['confidence']) && $cve['confidence'] !== null && (int) $cve['confidence'] < 60;
    }

    private static function computeUncached(array $cve, array $asset): array
    {
        $f = [];
        if ($cve['cvss_score'] !== null && $cve['cvss_score'] !== '') {
            $f[] = [sprintf(__('CVSS %s %.1f (%s)', 'vulnwatch'), $cve['cvss_version'] ?? '', $cve['cvss_score'], Cve::severityLabel($cve['severity'] ?? null)), (int) round(((float) $cve['cvss_score']) * 5), 'CVSS ' . $cve['cvss_score']];
        } else {
            $f[] = ['Gravité inconnue (CVSS absent)', 15, 'CVSS ?'];
        }
        if (!empty($cve['is_kev'])) {
            $f[] = ['Exploitation connue (CISA KEV' . (!empty($cve['kev_due_date']) ? ', échéance ' . $cve['kev_due_date'] : '') . ')', 25, 'KEV'];
        }
        if (isset($cve['epss_score']) && $cve['epss_score'] !== null && $cve['epss_score'] !== '') {
            $e = (float) $cve['epss_score'];
            $pct = isset($cve['epss_percentile']) && $cve['epss_percentile'] !== null ? sprintf(__(', centile %d', 'vulnwatch'), (int) floor((float) $cve['epss_percentile'] * 100)) : '';
            $label = sprintf(__('EPSS %s %% de probabilité d\'exploitation à 30 jours%s', 'vulnwatch'), rtrim(rtrim(number_format($e * 100, 2, ',', ''), '0'), ','), $pct);
            $points = $e >= 0.5 ? 20 : ($e >= 0.1 ? 10 : ($e >= 0.01 ? 3 : 0));
            $f[] = [$label, $points, sprintf(__('EPSS %s %%', 'vulnwatch'), rtrim(rtrim(number_format($e * 100, 1, ',', ''), '0'), ','))];
        }
        $crit = (int) ($asset['criticality'] ?? 0);
        if ($crit > 0) {
            $f[] = ['Criticité de l\'actif : ' . self::criticalityLabel($crit), [1 => 0, 2 => 5, 3 => 10][$crit] ?? 0, 'criticité ' . self::criticalityLabel($crit)];
        }
        $exp = (int) ($asset['exposure'] ?? 0);
        if ($exp === 2) {
            $f[] = ['Actif exposé à Internet', 10, 'Internet'];
        } elseif ($exp === 1) {
            $f[] = ['Actif interne', 0, 'interne'];
        }
        $score = min(100, array_sum(array_column($f, 1)));
        if (!empty($cve['is_hint'])) {
            // Indice : produit reconnu par son nom seulement, aucune version publiée. Jamais au-dessus de P4,
            // pour ne pas noyer les failles rapprochées par les versions.
            $f[] = [__('Indice seulement : produit reconnu par son nom dans CISA KEV, aucune version publiée', 'vulnwatch'), 0, __('indice', 'vulnwatch')];
            $score = min($score, 39);
        }
        if (($cve['fstatus'] ?? $cve['status'] ?? null) === 'not_evaluated') {
            // Non évalué : rien ne dit que le poste est concerné, hors du calcul de priorité
            $f[] = [__('Non évalué (version inconnue ou non comparable) : hors priorité', 'vulnwatch'), 0, __('non évalué', 'vulnwatch')];
            $score = min($score, 19);
        }
        if (self::lowConfidence($cve)) {
            // « À vérifier » peu sûr : jamais au-dessus de P3, pour ne pas passer devant une faille établie
            $f[] = [sprintf(__('À vérifier, confiance faible (%d %%) : plafonné en P3', 'vulnwatch'), (int) $cve['confidence']), 0, __('confiance faible', 'vulnwatch')];
            $score = min($score, 59);
        }
        $level = match (true) {
            $score >= 80 => 'P1',
            $score >= 60 => 'P2',
            $score >= 40 => 'P3',
            default      => 'P4',
        };
        return ['score' => $score, 'level' => $level, 'factors' => $f];
    }

    public static function criticalityLabel(int $c): string
    {
        return [0 => __('non renseignée', 'vulnwatch'), 1 => 'faible', 2 => 'moyenne', 3 => 'haute'][$c] ?? 'non renseignée';
    }

    public static function exposureLabel(int $e): string
    {
        return [0 => 'inconnue', 1 => 'interne', 2 => __('exposé Internet', 'vulnwatch')][$e] ?? 'inconnue';
    }

    /** @return array{criticality:int, exposure:int} */
    public static function assetContext(string $itemtype, int $id): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $r = $DB->request(['FROM' => 'glpi_plugin_vulnwatch_assetcontexts', 'WHERE' => ['itemtype' => $itemtype, 'items_id' => $id]])->current();
        return ['criticality' => (int) ($r['criticality'] ?? 0), 'exposure' => (int) ($r['exposure'] ?? 0)];
    }
}
