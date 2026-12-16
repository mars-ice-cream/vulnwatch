<?php

namespace GlpiPlugin\Vulnwatch\Matching;

use GlpiPlugin\Vulnwatch\Inventory;
use GlpiPlugin\Vulnwatch\Logger;
use GlpiPlugin\Vulnwatch\Source\MsrcConnector;

/**
 * Vulnérabilités de Windows lui-même, d'après les bulletins Microsoft :
 *  - build complet connu (GLPI Agent ≥ 1.5) : comparé au build qui corrige → établi ou non affecté ;
 *  - build incomplet : la KB du correctif est cherchée dans les correctifs inventoriés ;
 *    absente, l'alerte reste « à vérifier » (une mise à jour cumulative plus récente peut la remplacer).
 * Les résultats portent la source « msrc » et sont suivis ici (correction, régression), pas par Analyzer.
 */
final class WindowsAnalyzer
{
    private const T_FINDINGS = 'glpi_plugin_vulnwatch_findings';
    private const T_ITEMS = 'glpi_plugin_vulnwatch_findings_items';

    /** @var array<string,int> */
    private array $stats = ['assets' => 0, 'no_build' => 0, 'established' => 0, 'to_check' => 0, 'not_affected' => 0, 'fixed' => 0, 'unverified' => 0, 'regressions' => 0];

    public function __construct(private string $now)
    {
    }

    /** @return array<string,int> */
    public function run(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $fixes = [];
        foreach ($DB->request(['SELECT' => ['x.*', 'c.cve_id'], 'FROM' => MsrcConnector::TABLE . ' AS x',
            'INNER JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['x' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]]]) as $f) {
            $fixes[WindowsBuild::key($f['family'], $f['base_build'], $f['arch'])][] = $f;
        }
        $kbs = Inventory::windowsKbs();
        $seen = [];
        $current = [];
        $touched = [];
        foreach (Inventory::windowsAssets() as $a) {
            $w = WindowsBuild::fromInventory($a['os'], $a['kernel'], $a['servicepack'], $a['arch'], $a['osversion']);
            if ($w === null) {
                continue;
            }
            $this->stats['assets']++;
            $assetKey = $a['itemtype'] . '|' . $a['items_id'];
            $current[$assetKey] = $w;
            if ($w['build'] === null) {
                $this->stats['no_build']++;
            }
            $key = WindowsBuild::key($w['family'], $w['base'], $w['arch']);
            foreach ($fixes[$key] ?? [] as $fx) {
                $r = self::decide($w, $fx, $kbs[$assetKey] ?? []);
                $this->stats[$r['status']]++;
                $osKey = 'win|' . $key . '|' . ($w['build'] ?? ('asset:' . $assetKey));
                $fid = $this->upsertFinding((int) $fx['plugin_vulnwatch_cves_id'], $osKey, $w, $r);
                $touched[$fid] = true;
                if (in_array($r['status'], ['established', 'to_check'], true)) {
                    $seen[$this->attach($fid, (int) $fx['plugin_vulnwatch_cves_id'], $a)] = true;
                }
            }
        }
        $this->trackDisappeared($seen, $current);
        Logger::log('Analyse Windows : ' . json_encode($this->stats));
        return $this->stats;
    }

    /**
     * @param array{family:string, base:string, arch:string, build:?string, label:string} $w
     * @param array<string,mixed> $fx ligne de msrcfixes
     * @param array<string,bool> $assetKbs
     * @return array{status:string, confidence:int, rule_text:string, reasons:list<string>, fixed_version:string}
     */
    public static function decide(array $w, array $fx, array $assetKbs): array
    {
        $kb = $fx['kb'] ? 'KB' . $fx['kb'] : 'mise à jour cumulative';
        $rule = sprintf('Bulletin Microsoft %s : %s corrigé en %s (%s)', $fx['cve_id'] ?? '', $fx['product'], $fx['fixed_build'], $kb);
        if ($w['build'] !== null) {
            if (WindowsBuild::compare($w['build'], (string) $fx['fixed_build']) >= 0) {
                return ['status' => 'not_affected', 'confidence' => 95, 'rule_text' => $rule, 'fixed_version' => (string) $fx['fixed_build'],
                    'reasons' => [sprintf('Build %s ≥ %s : correctif installé', $w['build'], $fx['fixed_build'])]];
            }
            return ['status' => 'established', 'confidence' => 95, 'rule_text' => $rule, 'fixed_version' => (string) $fx['fixed_build'],
                'reasons' => [sprintf('Build %s < %s : %s non installée', $w['build'], $fx['fixed_build'], $kb)]];
        }
        if ($fx['kb'] && isset($assetKbs[(string) $fx['kb']])) {
            return ['status' => 'not_affected', 'confidence' => 80, 'rule_text' => $rule, 'fixed_version' => (string) $fx['fixed_build'],
                'reasons' => [sprintf('%s présente dans les correctifs inventoriés', $kb)]];
        }
        return ['status' => 'to_check', 'confidence' => 40, 'rule_text' => $rule, 'fixed_version' => (string) $fx['fixed_build'],
            'reasons' => [
                sprintf('Révision du build inconnue (%s.x) : GLPI Agent 1.5 ou plus récent la remonte', $w['base']),
                sprintf('%s absente des correctifs inventoriés ; une mise à jour cumulative plus récente peut la remplacer', $kb),
            ]];
    }

    private function upsertFinding(int $cvePk, string $osKey, array $w, array $r): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $fields = [
            'softwares_id' => 0, 'plugin_vulnwatch_mappings_id' => 0, 'plugin_vulnwatch_criteria_id' => 0, 'source' => 'msrc',
            'status' => $r['status'], 'confidence' => $r['confidence'],
            'version_found' => $w['build'] ?? ('10.0.' . $w['base'] . '.? (révision inconnue)'),
            'fixed_version' => mb_substr($r['fixed_version'], 0, 128), 'rule_text' => $r['rule_text'],
            'reasons' => json_encode($r['reasons'], JSON_UNESCAPED_UNICODE),
            'product_label' => mb_substr($w['label'] !== '' ? $w['label'] : WindowsBuild::releaseLabel($w['base']), 0, 255),
            'date_eval' => $this->now,
        ];
        $fields['eval_hash'] = hash('sha256', $fields['status'] . $fields['confidence'] . $fields['rule_text'] . $fields['reasons'] . 'msrc');
        $where = ['plugin_vulnwatch_cves_id' => $cvePk, 'softwareversions_id' => 0, 'os_key' => mb_substr($osKey, 0, 128)];
        $row = $DB->request(['SELECT' => ['id', 'eval_hash'], 'FROM' => self::T_FINDINGS, 'WHERE' => $where])->current();
        if ($row) {
            $DB->update(self::T_FINDINGS, $row['eval_hash'] !== $fields['eval_hash'] ? $fields : ['date_eval' => $this->now], ['id' => $row['id']]);
            return (int) $row['id'];
        }
        $DB->insert(self::T_FINDINGS, $fields + $where + ['date_first_seen' => $this->now]);
        return (int) $DB->insertId();
    }

    private function attach(int $findingId, int $cvePk, array $a): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $key = ['plugin_vulnwatch_findings_id' => $findingId, 'itemtype' => $a['itemtype'], 'items_id' => (int) $a['items_id']];
        $data = ['entities_id' => (int) $a['entities_id'], 'inventory_date' => $a['last_inventory_update'], 'date_last_seen' => $this->now, 'plugin_vulnwatch_cves_id' => $cvePk];
        $row = $DB->request(['FROM' => self::T_ITEMS, 'WHERE' => $key])->current();
        if (!$row) {
            $wasFixed = (int) $DB->request(['COUNT' => 'c', 'FROM' => self::T_ITEMS, 'WHERE' => ['plugin_vulnwatch_cves_id' => $cvePk,
                'itemtype' => $a['itemtype'], 'items_id' => (int) $a['items_id'], 'state' => 'fixed']])->current()['c'] > 0;
            if ($wasFixed) {
                $data += ['is_regression' => 1, 'date_regression' => $this->now];
                $this->stats['regressions']++;
            }
            $DB->insert(self::T_ITEMS, $key + $data + ['state' => 'active', 'date_first_seen' => $this->now]);
            return (int) $DB->insertId();
        }
        if ($row['state'] !== 'active') {
            $data += ['state' => 'active', 'fix_kind' => null, 'fix_detail' => null, 'date_fixed' => null];
            if ($row['state'] === 'fixed') {
                $data += ['is_regression' => 1, 'date_regression' => $this->now];
                $this->stats['regressions']++;
            }
        }
        $DB->update(self::T_ITEMS, $data, ['id' => $row['id']]);
        return (int) $row['id'];
    }

    /**
     * @param array<int,bool> $seen
     * @param array<string, array{family:string, base:string, arch:string, build:?string, label:string}> $current
     */
    private function trackDisappeared(array $seen, array $current): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        foreach ($DB->request(['SELECT' => ['i.*', 'f.version_found'], 'FROM' => self::T_ITEMS . ' AS i',
            'INNER JOIN' => [self::T_FINDINGS . ' AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
            'WHERE' => ['f.source' => 'msrc', 'i.state' => ['active', 'unverified']]]) as $i) {
            if (isset($seen[(int) $i['id']])) {
                continue;
            }
            $asset = Inventory::assetState($i['itemtype'], (int) $i['items_id']);
            if (!$asset['exists'] || $asset['deleted']) {
                $DB->update(self::T_ITEMS, ['state' => 'out_of_scope', 'fix_detail' => 'Actif supprimé ou mis à la corbeille'], ['id' => $i['id']]);
                continue;
            }
            // Même CVE toujours ouverte sur l'actif par un autre résultat (build désormais connu) : suivi repris
            $still = (int) $DB->request(['COUNT' => 'c', 'FROM' => self::T_ITEMS, 'WHERE' => ['plugin_vulnwatch_cves_id' => $i['plugin_vulnwatch_cves_id'],
                'itemtype' => $i['itemtype'], 'items_id' => $i['items_id'], 'state' => 'active', 'NOT' => ['id' => $i['id']]]])->current()['c'] > 0;
            if ($still) {
                $DB->update(self::T_ITEMS, ['state' => 'closed', 'fix_detail' => 'Suivi repris par un résultat plus précis (build complet connu)'], ['id' => $i['id']]);
                continue;
            }
            $newer = $asset['last_inventory_update'] !== null && ($i['inventory_date'] === null || strtotime($asset['last_inventory_update']) > strtotime($i['inventory_date']));
            if (!$newer || Inventory::isStale($asset['last_inventory_update'])) {
                $this->stats['unverified']++;
                $DB->update(self::T_ITEMS, ['state' => 'unverified', 'fix_detail' => 'Correctif non confirmé : pas d\'inventaire récent depuis le constat'], ['id' => $i['id']]);
                continue;
            }
            $w = $current[$i['itemtype'] . '|' . $i['items_id']] ?? null;
            $detail = $w === null ? 'Windows n\'est plus l\'OS inventorié'
                : ($w['build'] !== null ? 'Windows mis à jour : ' . $i['version_found'] . ' → ' . $w['build'] : 'Correctif Microsoft constaté dans l\'inventaire');
            $this->stats['fixed']++;
            $DB->update(self::T_ITEMS, ['state' => 'fixed', 'fix_kind' => 'updated', 'fix_detail' => mb_substr($detail, 0, 255),
                'date_fixed' => $this->now, 'inventory_date' => $asset['last_inventory_update']], ['id' => $i['id']]);
        }
    }
}
