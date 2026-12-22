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
        $kbBuilds = [];
        foreach ($DB->request(['SELECT' => ['x.*', 'c.cve_id'], 'FROM' => MsrcConnector::TABLE . ' AS x',
            'INNER JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['x' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]]]) as $f) {
            $key = WindowsBuild::key($f['family'], $f['base_build'], $f['arch']);
            $fixes[$key][(int) $f['plugin_vulnwatch_cves_id']][] = $f;
            // Index KB → build, tous bulletins confondus : une KB cumulative récente amène à un build connu
            if ($f['kb']) {
                $kbBuilds[$key][(string) $f['kb']] = ['build' => (string) $f['fixed_build'], 'branch' => (string) ($f['branch'] ?? 'standard')];
            }
        }
        $kbs = Inventory::windowsKbs();
        $cveMeta = [];
        $cvePks = [];
        foreach ($fixes as $byCve) {
            foreach (array_keys($byCve) as $pk) {
                $cvePks[$pk] = true;
            }
        }
        foreach (array_chunk(array_keys($cvePks), 1000) as $chunk) {
            foreach ($DB->request(['SELECT' => ['id', 'cve_id', 'is_kev', 'cvss_score', 'epss_score'], 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['id' => $chunk]]) as $c) {
                $cveMeta[(int) $c['id']] = $c;
            }
        }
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
            $assetFs = [];
            foreach ($fixes[$key] ?? [] as $cvePk => $branches) {
                $r = self::decide($w, $branches, $kbs[$assetKey] ?? [], $kbBuilds[$key] ?? []);
                $this->stats[$r['status']]++;
                // Verdict qui dépend des KB de l'actif (build incomplet, ou build entre hotpatch et standard) :
                // un résultat par actif, sinon deux postes au même build s'écraseraient
                $osKey = 'win|' . $key . '|' . ($r['per_asset'] ? ($w['build'] ?? '') . '|asset:' . $assetKey : $w['build']);
                $fid = $this->upsertFinding($cvePk, $osKey, $w, $r);
                $touched[$fid] = true;
                if (in_array($r['status'], ['established', 'to_check'], true)) {
                    $m = $cveMeta[$cvePk] ?? [];
                    $assetFs[] = ['id' => $fid, 'plugin_vulnwatch_cves_id' => $cvePk, 'softwares_id' => 0, 'status' => $r['status'],
                        'fixed_version' => (string) $r['fixed_version'], 'version_found' => (string) ($w['build'] ?? ''),
                        'is_kev' => (int) ($m['is_kev'] ?? 0), 'cvss_score' => (float) ($m['cvss_score'] ?? 0), 'epss_score' => (float) ($m['epss_score'] ?? 0), 'cve_id' => (string) ($m['cve_id'] ?? '')];
                }
            }
            // Une ligne de suivi par actif pour Windows : CVE la plus grave en tête, build cible, nombre de CVE
            if ($assetFs !== []) {
                $seen[$this->attachRow($a, \GlpiPlugin\Vulnwatch\Matching\Analyzer::aggregate($assetFs))] = true;
            }
        }
        $this->trackDisappeared($seen, $current);
        Logger::log('Analyse Windows : ' . json_encode($this->stats));
        return $this->stats;
    }

    /**
     * Les mises à jour Windows sont cumulatives : seul le build compte. Une KB n'est qu'un indice,
     * car elle change selon la filière (standard, hotpatch).
     *
     * @param array{family:string, base:string, arch:string, build:?string, label:string} $w
     * @param array<string,mixed>|list<array<string,mixed>> $branches lignes de msrcfixes d'une CVE pour ce Windows (une par filière)
     * @param array<string,bool> $assetKbs KB inventoriées sur l'actif
     * @param array<string, array{build:string, branch:string}> $kbBuilds KB connues → build qu'elles apportent
     * @return array{status:string, confidence:int, rule_text:string, reasons:list<string>, fixed_version:string, per_asset:bool}
     */
    public static function decide(array $w, array $branches, array $assetKbs, array $kbBuilds = []): array
    {
        if (isset($branches['fixed_build'])) {
            $branches = [$branches];
        }
        $std = null;
        $hot = [];
        foreach ($branches as $b) {
            if (($b['branch'] ?? 'standard') === 'hotpatch') {
                $hot[] = $b;
            } else {
                $std ??= $b;
            }
        }
        $std ??= $hot[0];
        $fixed = (string) $std['fixed_build'];
        $kbTxt = static fn(array $b) => $b['kb'] ? 'KB' . $b['kb'] : 'mise à jour cumulative';
        $rule = sprintf('Bulletin Microsoft %s : %s corrigé en %s (%s ou ultérieure)', $std['cve_id'] ?? '', $std['product'], $fixed, $kbTxt($std));
        foreach ($hot as $h) {
            if ($h !== $std) {
                $rule .= sprintf(' ; filière hotpatch : %s (%s)', $h['fixed_build'], $kbTxt($h));
            }
        }
        $out = static fn(string $status, int $conf, array $reasons, bool $perAsset = false) => ['status' => $status, 'confidence' => $conf, 'rule_text' => $rule,
            'fixed_version' => $fixed, 'reasons' => $reasons, 'per_asset' => $perAsset || $w['build'] === null];

        if ($w['build'] !== null) {
            if (WindowsBuild::compare($w['build'], $fixed) >= 0) {
                return $out('not_affected', 95, [sprintf('Build installé %s ≥ build correctif %s', $w['build'], $fixed)]);
            }
            foreach ($hot as $h) {
                if ($h === $std || WindowsBuild::compare($w['build'], (string) $h['fixed_build']) < 0) {
                    continue;
                }
                if ($h['kb'] && isset($assetKbs[(string) $h['kb']])) {
                    return $out('not_affected', 90, [sprintf('Filière hotpatch : build %s ≥ %s et %s présente', $w['build'], $h['fixed_build'], $kbTxt($h))], true);
                }
                // Entre le build hotpatch et le build standard : corrigé seulement si le poste est en filière hotpatch
                return $out('to_check', 60, [
                    sprintf('Build %s ≥ build hotpatch %s mais < build standard %s', $w['build'], $h['fixed_build'], $fixed),
                    'Corrigé si le poste reçoit les hotpatchs (Windows Autopatch) ; sinon il manque la mise à jour du mois',
                ], true);
            }
            return $out('established', 95, [sprintf('Build installé %s < build correctif %s : mise à jour de sécurité manquante (%s ou ultérieure)', $w['build'], $fixed, $kbTxt($std))]);
        }

        // Build incomplet : on s'appuie sur les KB inventoriées
        foreach ($branches as $b) {
            if ($b['kb'] && isset($assetKbs[(string) $b['kb']])) {
                return $out('not_affected', 80, [sprintf('%s présente dans les correctifs inventoriés', $kbTxt($b))]);
            }
        }
        // Une KB cumulative plus récente remplace celle du bulletin : on regarde le build qu'elle apporte
        $best = null;
        foreach ($assetKbs as $kb => $_) {
            $known = $kbBuilds[(string) $kb] ?? null;
            if ($known !== null && ($best === null || WindowsBuild::compare($known['build'], $best['build']) > 0)) {
                $best = $known + ['kb' => (string) $kb];
            }
        }
        if ($best !== null) {
            $target = $best['branch'] === 'hotpatch' ? null : $fixed;
            foreach ($hot as $h) {
                if ($best['branch'] === 'hotpatch') {
                    $target = (string) $h['fixed_build'];
                }
            }
            if ($target !== null && WindowsBuild::compare($best['build'], $target) >= 0) {
                return $out('not_affected', 75, [sprintf('KB%s installée (cumulative, build %s) ≥ build correctif %s', $best['kb'], $best['build'], $target)]);
            }
        }
        return $out('to_check', 40, [
            sprintf('Révision du build inconnue (%s.x) : GLPI Agent 1.5 ou plus récent la remonte', $w['base']),
            sprintf('%s absente des correctifs inventoriés, et aucune KB plus récente connue', $kbTxt($std)),
        ]);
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
            if ($row['eval_hash'] !== $fields['eval_hash']) {
                $DB->update(self::T_FINDINGS, $fields, ['id' => $row['id']]); // inchangé : aucune écriture
            }
            return (int) $row['id'];
        }
        $DB->insert(self::T_FINDINGS, $fields + $where + ['date_first_seen' => $this->now]);
        return (int) $DB->insertId();
    }

    /** Ligne de suivi Windows de l'actif (clé « win »). @param array<string,mixed> $agg résultat d'Analyzer::aggregate */
    private function attachRow(array $a, array $agg): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $key = ['itemtype' => $a['itemtype'], 'items_id' => (int) $a['items_id'], 'track_key' => 'win'];
        $data = ['entities_id' => (int) $a['entities_id'], 'inventory_date' => $a['last_inventory_update'], 'softwareversions_id' => 0,
            'plugin_vulnwatch_findings_id' => (int) $agg['lead']['id'], 'plugin_vulnwatch_cves_id' => (int) $agg['lead']['plugin_vulnwatch_cves_id'],
            'cve_list' => $agg['cve_list'], 'cve_count' => $agg['cve_count'], 'kev_count' => $agg['kev_count'], 'target_version' => $agg['target_version'], 'is_hint' => 0];
        $row = $DB->request(['FROM' => self::T_ITEMS, 'WHERE' => $key])->current();
        if (!$row) {
            $DB->insert(self::T_ITEMS, $key + $data + ['state' => 'active', 'date_first_seen' => $this->now, 'date_last_seen' => $this->now]);
            return (int) $DB->insertId();
        }
        if ($row['state'] !== 'active') {
            $data += ['state' => 'active', 'fix_kind' => null, 'fix_detail' => null, 'date_fixed' => null];
            if ($row['state'] === 'fixed') {
                $data += ['is_regression' => 1, 'date_regression' => $this->now];
                $this->stats['regressions']++;
            }
        } else {
            $same = $a['last_inventory_update'] !== null;
            foreach ($data as $k => $v) {
                if ((string) ($row[$k] ?? '') !== (string) ($v ?? '')) {
                    $same = false;
                    break;
                }
            }
            if ($same) {
                return (int) $row['id']; // rien n'a changé : aucune écriture
            }
        }
        $DB->update(self::T_ITEMS, $data + ['date_last_seen' => $this->now], ['id' => $row['id']]);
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
            if (Inventory::isExcluded($asset)) {
                $DB->update(self::T_ITEMS, ['state' => 'out_of_scope', 'fix_detail' => 'Actif exclu de l\'analyse (statut GLPI exclu ou inventaire trop ancien) : voir la liste des actifs exclus'], ['id' => $i['id']]);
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
