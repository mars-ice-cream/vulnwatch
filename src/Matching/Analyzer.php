<?php

namespace GlpiPlugin\Vulnwatch\Matching;

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Inventory;
use GlpiPlugin\Vulnwatch\Logger;

/**
 * Rapprochement local inventaire ↔ critères d'applicabilité, puis suivi des corrections.
 *
 * 1. regroupe les logiciels installés par (nom normalisé, éditeur normalisé) ;
 * 2. met à jour les associations vers les produits CPE connus (sans écraser une décision manuelle) ;
 * 3. évalue chaque couple (CVE, version logicielle) une seule fois, quel que soit le nombre d'actifs ;
 * 4. rattache le résultat aux actifs et suit corrections, régressions et inventaires anciens.
 *
 * Aucune donnée d'inventaire ne sort de GLPI.
 */
final class Analyzer
{
    public const T_MAPPINGS = 'glpi_plugin_vulnwatch_mappings';
    public const T_FINDINGS = 'glpi_plugin_vulnwatch_findings';
    public const T_ITEMS    = 'glpi_plugin_vulnwatch_findings_items';
    public const T_CRITERIA = 'glpi_plugin_vulnwatch_criteria';

    /** @var array<string,int> */
    private array $stats = ['versions' => 0, 'mappings' => 0, 'evaluations' => 0, 'cache_hits' => 0, 'findings' => 0,
        'attached' => 0, 'fixed' => 0, 'unverified' => 0, 'regressions' => 0, 'closed' => 0, 'distro' => 0];

    private string $now;
    private bool $ownTx = false;
    /** Associations automatiques ou proposées que l'analyse ne propose plus (nom, éditeur ou dictionnaire changé) @var array<int,bool> */
    private array $staleMappings = [];
    /** Résultats déjà enregistrés pour la version en cours : CVE → id et empreinte @var array<int,array{id:int,eval_hash:string}> */
    private array $findingIndex = [];
    private int $findingIndexVersion = -1;
    /** @var array<int,int> drapeaux par CVE (CVE_*) */
    private array $cveMeta = [];
    /** @var array<int,int> */
    private array $rejectedCves = [];

    public function __construct()
    {
        $this->now = date('Y-m-d H:i:s');
    }

    /** @return array<string,int> */
    public function run(): array
    {
        try {
            return $this->doRun();
        } catch (\Throwable $e) {
            /** @var \DBmysql $DB */
            global $DB;
            if ($this->ownTx) {
                $DB->rollBack();
                $this->ownTx = false;
            }
            throw $e;
        }
    }

    /** @var array<string,string> anciennes versions écartées (« itemtype|id|svid » → version plus récente) */
    private array $superseded = [];

    /** @return array<string,int> */
    private function doRun(): array
    {
        /** @var \DBmysql $DB */
        global $DB;

        $installed = Inventory::installedSoftwareVersions();
        $this->stats['versions'] = count($installed);

        // Produits connus (cités par au moins un critère vulnérable)
        $productsByToken = [];
        $knownProducts = [];
        foreach ($DB->request(['SELECT' => ['vendor', 'product'], 'DISTINCT' => true, 'FROM' => self::T_CRITERIA, 'WHERE' => ['part' => 'a']]) as $r) {
            $vp = $r['vendor'] . ':' . $r['product'];
            $tok = Normalizer::cpeToken($r['product']);
            $productsByToken[$tok][] = $vp;
            $knownProducts[$vp] = Normalizer::tokens($tok);
        }

        // CVE rejetées (NVD « Rejected », CVE.org « REJECTED », description « ** REJECT ** ») et CVE anciennes
        $cveMeta = $this->cveMeta = $this->cveMeta();
        $this->rejectedCves = array_filter($cveMeta, static fn(int $f) => ($f & self::CVE_REJECTED) !== 0);

        // Filet de sécurité KEV : CVE activement exploitées sans aucune plage de versions (la NVD n'en publie
        // plus pour une partie des CVE récentes). Repérées par le nom du produit, jamais « établies ».
        $kevHints = $this->kevHints();

        // Postes réellement concernés (actif ni supprimé, ni modèle, ni exclu par son statut ou son ancienneté
        // d'inventaire) : une version installée seulement sur des postes écartés n'est pas évaluée, sinon ses
        // résultats resteraient « actifs » sans aucun poste rattaché
        $links = Inventory::linksForVersions(array_map(static fn($s) => $s['softwareversions_id'], $installed));
        // Une ancienne version restée dans l'inventaire à côté d'une plus récente du même logiciel : écartée
        $versionInfo = [];
        foreach ($installed as $s) {
            $versionInfo[(int) $s['softwareversions_id']] = ['name' => (string) $s['name'], 'manufacturer' => (string) $s['manufacturer'], 'version' => (string) $s['version']];
        }
        [$links, $sup] = Inventory::dropSuperseded($links, $versionInfo);
        $this->stats['superseded'] = count($sup);
        $this->superseded = array_map(static fn($newer) => sprintf('Version plus récente du même logiciel installée sur le poste (%s) : seule la plus récente est suivie', $newer), $sup);
        // Paquets de transition vers snap (Ubuntu) et .NET Desktop Runtime doublé du .NET Runtime de même version
        [$links, $other] = Inventory::dropRedundant($links, $versionInfo);
        $this->superseded += $other;
        $this->stats['redundant'] = count($other);
        unset($versionInfo, $sup, $other);
        $osByVersion = [];
        $linksByVersion = [];
        $distroByVersion = [];
        foreach ($links as $l) {
            $osByVersion[$l['softwareversions_id']][Evaluator::osFamily($l['os'])] = true;
            $linksByVersion[$l['softwareversions_id']][] = $l;
            $d = Distro::detect($l['os'], $l['osversion'] ?? '');
            $distroByVersion[$l['softwareversions_id']][$d === null ? 'none' : $d['distro'] . '|' . $d['release'] . '|' . ($d['derivative'] ?? '')] = $d;
        }
        unset($links);
        $installed = array_values(array_filter($installed, static fn($s) => isset($linksByVersion[$s['softwareversions_id']])));
        $allVersionIds = array_map(static fn($s) => $s['softwareversions_id'], $installed);
        $this->stats['versions'] = count($installed);

        // 1. groupes de logiciels
        $groups = [];
        foreach ($installed as $sv) {
            $key = Normalizer::softwareName($sv['name']) . '|' . Normalizer::manufacturer($sv['manufacturer']);
            $groups[$key]['sample'] ??= $sv;
            $groups[$key]['versions'][$sv['softwareversions_id']] = $sv;
        }
        $advisories = $this->loadDistroAdvisories();

        $touchedFindings = [];
        $criteriaCache = [];
        $criteriaRows = 0;
        foreach ($groups as $key => $group) {
            [$nameNorm, $manufNorm] = explode('|', $key, 2);
            $mappings = $this->syncMappings($nameNorm, $manufNorm, $group['sample'], $productsByToken, $knownProducts);
            $active = [];
            foreach ($mappings as $m) {
                if ($m['status'] === 'rejected' || ($m['status'] === 'proposed' && Config::get('proposed_mappings_alert') !== '1')) {
                    continue; // une association seulement « proposée » attend une validation : pas d'alerte
                }
                $vp = $m['vendor'] . ':' . $m['product'];
                if (!isset($criteriaCache[$vp])) {
                    // Mémoire bornée : avec « toutes les CVE des produits suivis », un produit peut porter des milliers de critères
                    if ($criteriaRows > 50000) {
                        $criteriaCache = [];
                        $criteriaRows = 0;
                    }
                    $criteriaCache[$vp] = iterator_to_array($DB->request(['FROM' => self::T_CRITERIA, 'WHERE' => ['vendor' => $m['vendor'], 'product' => $m['product'], 'part' => 'a', 'is_vulnerable' => 1]]), false);
                    $criteriaRows += count($criteriaCache[$vp]);
                }
                $active[] = [$m, $vp];
            }
            $kevForGroup = $this->kevHintsFor($kevHints, $nameNorm, $manufNorm, $mappings);
            $this->begin();
            // Une version à la fois : seuls ses résultats sont en mémoire. Les versions identiques (même numéro,
            // mêmes familles d'OS) du groupe partagent la même évaluation.
            $evalByVersion = [];
            foreach ($group['versions'] as $svid => $sv) {
                $families = array_keys($osByVersion[$svid] ?? []);
                sort($families);
                $vk = $sv['version'] . '|' . implode(',', $families) . '|' . $sv['arch'];
                if (!isset($evalByVersion[$vk])) {
                    $pending = [];
                    $byCve = [];
                    $partial = [];
                    foreach ($active as [$m, $vp]) {
                        foreach ($criteriaCache[$vp] as $c) {
                            $cvePk = (int) $c['plugin_vulnwatch_cves_id'];
                            $flags = $cveMeta[$cvePk] ?? 0;
                            if ($flags & self::CVE_REJECTED) {
                                continue;
                            }
                            // CVE de plus de 2 ans, hors KEV, sans aucune version (ex. Outlook 2000 dans la NVD) :
                            // rien ne permet d'en tirer une alerte sur une version actuelle
                            if (($flags & self::CVE_OLD_NOT_KEV) && self::unbounded($c)) {
                                continue;
                            }
                            $r = Evaluator::evaluate($c, $sv['version'], $m, ['os_families' => $families, 'arch' => $sv['arch'], 'name' => (string) $sv['name'], 'kev' => (bool) ($flags & self::CVE_KEV)]);
                            $this->stats['evaluations']++;
                            $pending[(int) $c['plugin_vulnwatch_cves_id']][] = $r + ['criteria_id' => (int) $c['id'],
                                'source' => str_starts_with((string) $c['source'], 'cve5') ? 'cve5' : 'nvd', 'mapping_id' => (int) $m['id']];
                            $byCve[$cvePk][] = [$c, $m];
                            if (count($families) > 1 && preg_grep('/partie des actifs seulement/u', $r['reasons'] ?? []) !== []) {
                                $partial[$cvePk] = true; // condition de système : à évaluer poste par poste (par famille d'OS)
                            }
                        }
                    }
                    $combined = [];
                    foreach ($pending as $cvePk => $results) {
                        $combined[$cvePk] = Evaluator::combine($results);
                    }
                    // Condition de système (Windows seulement, Linux seulement…) sur une version présente sous plusieurs
                    // systèmes : le résultat est calculé pour chaque famille d'OS, puis appliqué à chaque poste selon
                    // son système. Un serveur Linux ne fait plus passer tous les postes Windows en « à vérifier ».
                    foreach (array_keys($partial) as $cvePk) {
                        $perFam = [];
                        foreach ($families as $fam) {
                            $res = [];
                            foreach ($byCve[$cvePk] as [$c, $m]) {
                                $res[] = Evaluator::evaluate($c, $sv['version'], $m, ['os_families' => [$fam], 'arch' => $sv['arch'], 'name' => (string) $sv['name'], 'kev' => (bool) (($cveMeta[$cvePk] ?? 0) & self::CVE_KEV)])
                                    + ['criteria_id' => (int) $c['id'], 'source' => str_starts_with((string) $c['source'], 'cve5') ? 'cve5' : 'nvd', 'mapping_id' => (int) $m['id']];
                                $this->stats['evaluations']++;
                            }
                            $perFam[$fam] = Evaluator::combine($res);
                        }
                        $best = Evaluator::combine(array_values(array_filter($perFam)));
                        if ($best === null) {
                            continue;
                        }
                        $best['os_status'] = implode(',', array_map(static fn($f, $r) => $f . ':' . ($r['status'] ?? Evaluator::NOT_AFFECTED), array_keys($perFam), $perFam));
                        $best['reasons'][] = 'Évalué selon le système de chaque poste : ' . implode(' ; ', array_map(static fn($f, $r) => $f . ' → ' . ($r['status'] ?? Evaluator::NOT_AFFECTED), array_keys($perFam), $perFam));
                        $combined[$cvePk] = $best;
                    }
                    unset($pending, $byCve, $partial);
                    if (Evaluator::placeholderVersion((string) $sv['name'], (string) $sv['version'])) {
                        foreach ($combined as $cvePk => $r) {
                            if ($r !== null) {
                                $combined[$cvePk]['status'] = Evaluator::NOT_EVALUATED;
                                $combined[$cvePk]['confidence'] = 0;
                                $combined[$cvePk]['reasons'][] = sprintf('Version %s : numéro factice d\'Acrobat (aucune version publiée n\'a cette forme), non comparable', $sv['version']);
                            }
                        }
                    }
                    // Version « NN.0.0.0 » : numéro générique (souvent posé par l'installeur dans le registre), peu fiable
                    if (Evaluator::genericVersion((string) $sv['version'])) {
                        foreach ($combined as $cvePk => $r) {
                            if ($r !== null && $r['status'] === Evaluator::ESTABLISHED) {
                                $combined[$cvePk]['status'] = Evaluator::TO_CHECK;
                                $combined[$cvePk]['confidence'] = min((int) $r['confidence'], 50);
                                $combined[$cvePk]['reasons'][] = sprintf('Version %s : numéro générique, souvent posé par l\'installeur et non mis à jour, peu fiable', $sv['version']);
                            }
                        }
                    }
                    if (count($evalByVersion) >= 32) {
                        $evalByVersion = []; // mémoire bornée
                    }
                    $evalByVersion[$vk] = $combined;
                } else {
                    $this->stats['cache_hits']++;
                }
                $decided = $evalByVersion[$vk];
                // Avis de distribution : pour un paquet d'une Debian, Ubuntu ou RHEL identifiée, ils remplacent
                // les plages amont de la NVD (ils tiennent compte des rétroportages) et couvrent aussi les
                // paquets que la NVD ne sait pas rattacher.
                $ctx = $distroByVersion[$svid] ?? [];
                if (count($ctx) === 1 && reset($ctx) !== null) {
                    $d = reset($ctx);
                    foreach ($this->distroResults($advisories, $d, $sv) as $cvePk => $r) {
                        if (($cveMeta[$cvePk] ?? 0) & self::CVE_REJECTED) {
                            continue;
                        }
                        $mappingId = (int) ($decided[$cvePk]['mapping_id'] ?? 0);
                        $decided[$cvePk] = $r + ['mapping_id' => $mappingId, 'criteria_id' => 0, 'source' => 'distro'];
                        $this->stats['distro']++;
                    }
                }
                // Paquet d'une distribution Linux identifiée : ses avis font foi, pas de rapprochement par le nom
                $isDistroPackage = array_filter($ctx, static fn($d) => $d !== null) !== [];
                foreach ($isDistroPackage ? [] : $kevForGroup as $cvePk => $hint) {
                    if (!isset($decided[$cvePk]) && !(($cveMeta[$cvePk] ?? 0) & self::CVE_REJECTED)) {
                        $decided[$cvePk] = $hint + ['mapping_id' => (int) ($mappings[0]['id'] ?? 0)];
                        $this->stats['kev_name'] = ($this->stats['kev_name'] ?? 0) + 1;
                    }
                }
                foreach ($decided as $cvePk => $best) {
                    $fid = $this->upsertFinding($cvePk, $sv, $best['mapping_id'], $best);
                    // Seuls les résultats à suivre comptent pour la clôture des « non revus » (qui ignore les non affectés) :
                    // garder tous les identifiants coûtait des centaines de Mo sur un gros parc
                    if ($fid > 0 && !in_array($best['status'], ['not_affected', 'rejected'], true)) {
                        $touchedFindings[$fid] = true;
                    }
                }
            }
            $this->commit();
        }
        unset($criteriaCache, $groups, $installed);

        // Résultats plus produits par l'analyse : association rejetée ou critère retiré par la source
        $this->closeUntouchedFindings($touchedFindings, $allVersionIds);
        // Avant le rattachement : les anciennes lignes inutiles ne doivent pas être rattachées aux postes
        $this->stats['purged'] = self::purge(600);

        // 2. rattachement aux actifs et suivi des corrections
        $this->attachAndTrack($linksByVersion);

        // 3. Windows lui-même, d'après les bulletins Microsoft (build corrigé / KB)
        $this->stats['windows'] = (new WindowsAnalyzer($this->now))->run();

        Config::set(['analyze_last_run' => $this->now]);
        Logger::log('Analyse : ' . json_encode($this->stats));
        return $this->stats;
    }

    /**
     * Résumé d'une version : statut le plus grave, CVE de tête, liste des CVE, version cible.
     * @param list<array<string,mixed>> $fs résultats d'une même version (ou d'un même actif Windows)
     * @return array{status:string,lead:array<string,mixed>,cve_list:string,cve_count:int,kev_count:int,target_version:?string}
     */
    public static function aggregate(array $fs): array
    {
        $rank = ['established' => 3, 'to_check' => 2, 'not_evaluated' => 1];
        $top = max(array_map(static fn($f) => $rank[$f['status']] ?? 0, $fs));
        $status = array_search($top, $rank, true) ?: 'not_evaluated';
        // CVE listées : celles du statut le plus grave et les « à vérifier » ; les « non évalué » seulement s'il n'y a rien d'autre
        $kept = array_values(array_filter($fs, static fn($f) => $top === 1 ? true : in_array($f['status'], ['established', 'to_check'], true)));
        // Un indice (nom du produit dans CISA KEV, sans versions) passe après toute faille rapprochée par les versions
        $real = static fn($f) => ($f['source'] ?? '') === 'kev_name' ? 0 : 1;
        usort($kept, static fn($a, $b) => [$rank[$b['status']], $real($b), (int) $b['is_kev'], (float) $b['cvss_score'], (float) $b['epss_score'], (string) $b['cve_id']]
            <=> [$rank[$a['status']], $real($a), (int) $a['is_kev'], (float) $a['cvss_score'], (float) $a['epss_score'], (string) $a['cve_id']]);
        $ids = array_values(array_unique(array_map(static fn($f) => (int) $f['plugin_vulnwatch_cves_id'], $kept)));
        // Version cible : la plus haute des versions corrigées. Chaque CVE donne déjà la correction qui vaut pour la
        // version installée (une ESR reçoit sa version ESR) : la plus haute les couvre toutes.
        $pool = array_values(array_unique(array_filter(array_map(static fn($f) => trim((string) ($f['fixed_version'] ?? '')), $kept), static fn($v) => $v !== '' && !str_starts_with($v, '>'))));
        $target = null;
        foreach ($pool as $v) {
            if ($target === null || (VersionComparator::compare($v, $target) ?? 0) > 0) {
                $target = $v;
            }
        }
        // Faille bornée « jusqu'à X inclus » sans version corrigée connue : la cible doit dépasser X. Si X est au-delà
        // de la plus haute version corrigée, c'est « > X » qui couvre toutes les failles (UltraVNC : 1.3.8.1 ne suffit pas
        // quand une autre faille touche jusqu'à 1.8.2.2).
        foreach ($kept as $f) {
            $fv = trim((string) ($f['fixed_version'] ?? ''));
            if (!str_starts_with($fv, '>')) {
                continue;
            }
            $bound = trim(ltrim($fv, '> '));
            $cur = $target === null ? null : trim(ltrim($target, '> '));
            if ($bound !== '' && ($cur === null || (VersionComparator::compare($bound, $cur) ?? 0) >= 0)) {
                $target = '> ' . $bound;
            }
        }
        return ['status' => $status, 'lead' => $kept[0], 'is_hint' => ($kept[0]['source'] ?? '') === 'kev_name' ? 1 : 0, 'cve_list' => implode(',', $ids), 'cve_count' => count($ids),
            'kev_count' => count(array_unique(array_map(static fn($f) => (int) $f['plugin_vulnwatch_cves_id'], array_filter($kept, static fn($f) => (int) $f['is_kev'] === 1)))),
            'target_version' => $target !== null ? mb_substr($target, 0, 255) : null];
    }

    /** La ligne de suivi a-t-elle déjà ces valeurs ? (évite une écriture inutile) */
    private static function sameRow(array $row, array $data): bool
    {
        foreach (['entities_id', 'plugin_vulnwatch_findings_id', 'plugin_vulnwatch_cves_id', 'cve_count', 'kev_count', 'softwareversions_id', 'is_hint'] as $k) {
            if ((int) ($row[$k] ?? 0) !== (int) ($data[$k] ?? 0)) {
                return false;
            }
        }
        foreach (['inventory_date', 'cve_list', 'target_version'] as $k) {
            if ((string) ($row[$k] ?? '') !== (string) ($data[$k] ?? '')) {
                return false;
            }
        }
        return true;
    }

    /** Transactions courtes (un logiciel, ou 1 000 rattachements) : moins de validations, verrous brefs. */
    private function begin(): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        if (!$this->ownTx) {
            $DB->beginTransaction(); // dans une transaction existante, GLPI pose un point de sauvegarde
            $this->ownTx = true;
        }
    }

    private function commit(): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        if ($this->ownTx) {
            $DB->commit();
        }
        $this->ownTx = false;
    }

    /** @return array{byPackage: array<string, list<array<string,mixed>>>, byBinary: array<string, list<array<string,mixed>>>} */
    private function loadDistroAdvisories(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $idx = ['byPackage' => [], 'byBinary' => []];
        if (!$DB->tableExists('glpi_plugin_vulnwatch_distroadvisories')) {
            return $idx;
        }
        foreach ($DB->request(['FROM' => 'glpi_plugin_vulnwatch_distroadvisories']) as $a) {
            $base = $a['distro'] . '|' . $a['release'] . '|';
            $idx['byPackage'][$base . $a['package']][] = $a;
            foreach (json_decode((string) $a['binaries'], true) ?: [] as $b) {
                $idx['byBinary'][$base . $b][] = $a;
            }
        }
        return $idx;
    }

    /**
     * Verdicts des avis de distribution pour une version installée, par CVE.
     * @return array<int, array<string,mixed>>
     */
    private function distroResults(array $idx, array $d, array $sv): array
    {
        $base = $d['distro'] . '|' . $d['release'] . '|';
        $name = strtolower(trim($sv['name']));
        $found = [];
        foreach ($idx['byBinary'][$base . $name] ?? [] as $a) {
            $found[(int) $a['plugin_vulnwatch_cves_id']] ??= [$a, $a['package'] === $name ? 'exact' : 'binary'];
        }
        foreach (Distro::sourceCandidates($name) as $i => $candidate) {
            if ($i > 0 && !Distro::prefixAllowed($name, $candidate)) {
                continue;
            }
            foreach ($idx['byPackage'][$base . $candidate] ?? [] as $a) {
                // Rapprochement par le début du nom : seulement si l'avis ne donne pas la liste de ses paquets
                // binaires (sinon cette liste fait foi, et notre paquet n'y est pas)
                if ($i > 0 && $a['binaries'] !== null && $a['binaries'] !== '') {
                    continue;
                }
                $found[(int) $a['plugin_vulnwatch_cves_id']] ??= [$a, $i === 0 ? 'exact' : 'prefix'];
            }
        }
        $out = [];
        foreach ($found as $cvePk => [$a, $kind]) {
            $r = Distro::verdict($a, $sv['name'], $sv['version'], $d['derivative'], $kind);
            if ($kind === 'prefix' && $r['status'] === 'established') {
                // Rattachement par le nom seulement : jamais une certitude
                $r['status'] = 'to_check';
                $r['confidence'] = min((int) $r['confidence'], 50);
            }
            $out[$cvePk] = $r;
        }
        return $out;
    }

    /** @return list<array<string,mixed>> mappings applicables (y compris rejetés, filtrés ensuite) */
    private function syncMappings(string $nameNorm, string $manufNorm, array $sample, array $productsByToken, array $knownProducts): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $existing = [];
        foreach ($DB->request(['FROM' => self::T_MAPPINGS, 'WHERE' => ['name_norm' => $nameNorm, 'manufacturer_norm' => $manufNorm]]) as $r) {
            $existing[$r['vendor'] . ':' . $r['product']] = $r;
        }
        $current = [];
        foreach (Mapper::candidates($nameNorm, $manufNorm, $productsByToken, $knownProducts, (string) ($sample['name'] ?? '')) as $c) {
            $vp = $c['vendor'] . ':' . $c['product'];
            $current[$vp] = true;
            if (isset($existing[$vp])) {
                $row = $existing[$vp];
                if (in_array($row['status'], ['validated', 'rejected'], true)) {
                    continue; // décision manuelle réutilisée telle quelle
                }
                if ($row['status'] !== $c['status'] || (int) $row['confidence'] !== $c['confidence']) {
                    $DB->update(self::T_MAPPINGS, ['status' => $c['status'], 'confidence' => $c['confidence'], 'reason' => $c['reason'], 'date_mod' => $this->now], ['id' => $row['id']]);
                    $existing[$vp] = array_merge($row, $c);
                }
                continue;
            }
            $DB->insert(self::T_MAPPINGS, [
                'name_norm' => $nameNorm, 'manufacturer_norm' => $manufNorm,
                'sample_name' => mb_substr($sample['name'], 0, 255), 'sample_manufacturer' => mb_substr($sample['manufacturer'], 0, 255),
                'vendor' => $c['vendor'], 'product' => $c['product'], 'status' => $c['status'], 'confidence' => $c['confidence'],
                'reason' => mb_substr($c['reason'], 0, 512), 'date_creation' => $this->now, 'date_mod' => $this->now,
            ]);
            $existing[$vp] = ['id' => (int) $DB->insertId()] + $c + ['name_norm' => $nameNorm];
            $this->stats['mappings']++;
        }
        // Une association automatique ou proposée que l'analyse ne propose plus (renommage, dictionnaire corrigé) ne
        // produit plus de résultat : avant, elle continuait d'alimenter des « à vérifier » jusqu'à un rejet manuel.
        // Décisions humaines et propositions de l'assistant IA restent prises en compte.
        foreach ($existing as $vp => $row) {
            if (!isset($current[$vp]) && in_array($row['status'] ?? '', ['auto', 'proposed'], true)
                && ($row['reason'] ?? '') !== \GlpiPlugin\Vulnwatch\AiReview::PROPOSED_REASON && ($row['ai_verdict'] ?? '') !== 'accept') {
                $this->staleMappings[(int) $row['id']] = true;
                unset($existing[$vp]);
            }
        }
        return array_values($existing);
    }

    private function upsertFinding(int $cvePk, array $sv, int $mappingId, array $r): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $fields = [
            'softwares_id' => $sv['softwares_id'],
            'plugin_vulnwatch_mappings_id' => $mappingId,
            'plugin_vulnwatch_criteria_id' => $r['criteria_id'],
            'source' => $r['source'] ?? 'nvd',
            'status' => $r['status'],
            'confidence' => $r['confidence'],
            'version_found' => mb_substr($sv['version'], 0, 255),
            'fixed_version' => $r['fixed_version'] !== null ? mb_substr($r['fixed_version'], 0, 128) : null,
            'rule_text' => $r['rule_text'],
            'reasons' => json_encode($r['reasons'], JSON_UNESCAPED_UNICODE),
            'os_status' => $r['os_status'] ?? null,
            'date_eval' => $this->now,
        ];
        $fields['eval_hash'] = hash('sha256', $fields['status'] . $fields['confidence'] . $fields['rule_text'] . $fields['reasons'] . $mappingId . $fields['source'] . $fields['os_status']);
        // Résultats existants de la version lus en une requête (avant : une requête par CVE × version, soit des
        // millions sur un gros parc)
        $svid = (int) $sv['softwareversions_id'];
        if ($this->findingIndexVersion !== $svid) {
            $this->findingIndexVersion = $svid;
            $this->findingIndex = [];
            foreach ($DB->request(['SELECT' => ['id', 'plugin_vulnwatch_cves_id', 'eval_hash'], 'FROM' => self::T_FINDINGS,
                'WHERE' => ['softwareversions_id' => $svid], 'ORDER' => 'id']) as $f) {
                $this->findingIndex[(int) $f['plugin_vulnwatch_cves_id']] ??= ['id' => (int) $f['id'], 'eval_hash' => (string) $f['eval_hash']];
            }
        }
        $row = $this->findingIndex[$cvePk] ?? null;
        if ($row === null && $r['status'] === Evaluator::NOT_AFFECTED) {
            // Jamais signalé et non affecté : rien à enregistrer (ces lignes faisaient l'essentiel de la table)
            $this->stats['not_affected_skipped'] = ($this->stats['not_affected_skipped'] ?? 0) + 1;
            return 0;
        }
        if ($row === null && $r['status'] === Evaluator::NOT_EVALUATED && !(($this->cveMeta[$cvePk] ?? 0) & self::CVE_SEVERE)
            && preg_match('/^(La source désigne les versions par année|Borne de la source non comparable|Version de la source non comparable)/u', (string) ($r['reasons'][0] ?? ''))) {
            // « Non évalué » à cause de la façon dont la source écrit ses versions (années d'Office, de SQL Server…) :
            // gardé seulement pour les CVE exploitées ou critiques, sinon une ligne par CVE × version installée.
            // Une version absente de l'inventaire reste signalée (c'est un défaut de l'inventaire à corriger).
            $this->stats['not_evaluated_skipped'] = ($this->stats['not_evaluated_skipped'] ?? 0) + 1;
            return 0;
        }
        if ($row) {
            // Résultat inchangé : aucune écriture (date_eval = date du dernier changement)
            if ($row['eval_hash'] !== $fields['eval_hash']) {
                $DB->update(self::T_FINDINGS, $fields, ['id' => $row['id']]);
                $this->findingIndex[$cvePk]['eval_hash'] = $fields['eval_hash'];
            }
            return (int) $row['id'];
        }
        $DB->insert(self::T_FINDINGS, $fields + ['plugin_vulnwatch_cves_id' => $cvePk, 'softwareversions_id' => $sv['softwareversions_id'], 'date_first_seen' => $this->now]);
        $this->stats['findings']++;
        $id = (int) $DB->insertId();
        $this->findingIndex[$cvePk] = ['id' => $id, 'eval_hash' => $fields['eval_hash']];
        return $id;
    }

    /** @param array<int,bool> $touched */
    private function closeUntouchedFindings(array $touched, array $installedVersionIds): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $installed = array_flip($installedVersionIds);
        $reasons = [
            'stale' => ['not_affected', 'Association logiciel → produit plus proposée par l\'analyse (nom, éditeur ou dictionnaire modifié) : à valider à nouveau si elle était juste'],
            'rejected' => ['rejected', 'Association logiciel → produit rejetée par un administrateur'],
            'cve_rejected' => ['not_affected', 'CVE rejetée par la NVD ou CVE.org : ce n\'est pas une vulnérabilité'],
            'source' => ['not_affected', 'Plus aucun critère exploitable ne couvre cette version (source mise à jour, ou CVE de plus de 2 ans sans version précise)'],
            'pending' => ['not_affected', 'Association logiciel → produit seulement proposée : à valider dans Associations pour produire des alertes'],
        ];
        $pending = array_fill_keys(array_keys($reasons), []);
        $flush = function (string $k) use (&$pending, $reasons, $DB): void {
            if ($pending[$k] === []) {
                return;
            }
            [$status, $reason] = $reasons[$k];
            // Une requête par lot de 1 000 (avant : une validation par ligne, des heures sur des millions de résultats)
            $DB->update(self::T_FINDINGS, ['status' => $status, 'date_eval' => $this->now, 'eval_hash' => '',
                'reasons' => json_encode([$reason], JSON_UNESCAPED_UNICODE)], ['id' => $pending[$k]]);
            $this->stats['closed_findings'] = ($this->stats['closed_findings'] ?? 0) + count($pending[$k]);
            $pending[$k] = [];
        };
        // Lecture par pages (l'ensemble peut compter des millions de lignes : jamais tout en mémoire)
        $last = 0;
        do {
            $page = iterator_to_array($DB->request(['SELECT' => ['f.id', 'f.softwareversions_id', 'f.plugin_vulnwatch_mappings_id', 'f.plugin_vulnwatch_cves_id', 'm.status AS mstatus'],
                'FROM' => self::T_FINDINGS . ' AS f',
                'LEFT JOIN' => [self::T_MAPPINGS . ' AS m' => ['ON' => ['f' => 'plugin_vulnwatch_mappings_id', 'm' => 'id']]],
                'WHERE' => ['f.id' => ['>', $last], ['NOT' => ['f.status' => ['not_affected', 'rejected']]], ['NOT' => ['f.source' => 'msrc']]],
                'ORDER' => 'f.id', 'LIMIT' => 20000]), false);
            $this->begin();
            foreach ($page as $f) {
                $last = (int) $f['id'];
                if (isset($touched[$f['id']])) {
                    continue;
                }
                if (isset($this->staleMappings[(int) $f['plugin_vulnwatch_mappings_id']])) {
                    $k = 'stale';
                } elseif ((int) $f['plugin_vulnwatch_mappings_id'] > 0 && (($f['mstatus'] ?? null) === 'rejected' || $f['mstatus'] === null)) {
                    // Un résultat issu d'un avis de distribution n'a pas d'association (mappings_id = 0)
                    $k = 'rejected';
                } elseif (isset($this->rejectedCves[(int) $f['plugin_vulnwatch_cves_id']])) {
                    $k = 'cve_rejected';
                } elseif (($f['mstatus'] ?? null) === 'proposed' && Config::get('proposed_mappings_alert') !== '1') {
                    $k = 'pending';
                } elseif (isset($installed[$f['softwareversions_id']])) {
                    // Version toujours installée mais plus couverte par aucun critère : la source a changé
                    $k = 'source';
                } else {
                    continue; // version plus installée nulle part : le suivi par actif décide, la purge nettoie
                }
                $pending[$k][] = (int) $f['id'];
                if (count($pending[$k]) >= 1000) {
                    $flush($k);
                }
            }
            foreach (array_keys($pending) as $k) {
                $flush($k);
            }
            $this->commit();
        } while (count($page) === 20000);
    }

    /**
     * Une ligne de suivi par actif et par version de logiciel (« sv:<id> ») : elle porte la CVE la plus grave
     * de la version (CVE de tête : exploitée d'abord, puis CVSS, EPSS, la plus récente), la liste et le nombre
     * des CVE, et la version cible (plus haute version corrigée, sur la branche installée si possible).
     * Les CVE restent connues une par une au niveau de la version (table des résultats), pas par actif.
     * @param array<int, list<array<string,mixed>>> $linksByVersion
     */
    /**
     * Paquets binaires d'un même paquet source, à la même version, sur un même poste (libssl3, openssl,
     * libssl-dev…) : les avis de la distribution portent sur le paquet source, les CVE sont les mêmes.
     * Un seul est suivi (celui qui porte le nom du paquet source, sinon le premier).
     * @return array<string,string> « itemtype|id|svid » écartés → raison
     */
    private function sameSourcePackages(array $linksByVersion): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $src = [];
        foreach ($DB->request(['SELECT' => ['f.softwareversions_id', 'f.rule_text', 'f.version_found'], 'DISTINCT' => true, 'FROM' => self::T_FINDINGS . ' AS f',
            'WHERE' => ['f.source' => 'distro', 'f.status' => ['established', 'to_check']]]) as $r) {
            if (preg_match('/: paquet (\S+?)(?: |$)/u', (string) $r['rule_text'], $m)) {
                $src[(int) $r['softwareversions_id']] ??= $m[1] . '|' . $r['version_found'];
            }
        }
        if (count($src) < 2) {
            return [];
        }
        $groups = [];
        foreach ($src as $svid => $key) {
            foreach ($linksByVersion[$svid] ?? [] as $l) {
                $groups[$l['itemtype'] . '|' . $l['items_id'] . '|' . $key][] = $svid;
            }
        }
        $groups = array_filter($groups, static fn($g) => count($g) > 1);
        if ($groups === []) {
            return [];
        }
        $names = [];
        $ids = array_values(array_unique(array_merge(...array_values($groups))));
        foreach (array_chunk($ids, 1000) as $chunk) {
            foreach ($DB->request(['SELECT' => ['v.id', 's.name'], 'FROM' => 'glpi_softwareversions AS v',
                'INNER JOIN' => ['glpi_softwares AS s' => ['ON' => ['v' => 'softwares_id', 's' => 'id']]], 'WHERE' => ['v.id' => $chunk]]) as $r) {
                $names[(int) $r['id']] = (string) $r['name'];
            }
        }
        $drop = [];
        foreach ($groups as $gk => $svids) {
            [$itemtype, $itemsId, $source] = explode('|', $gk, 4);
            sort($svids);
            $primary = $svids[0];
            foreach ($svids as $s) {
                if (strtolower($names[$s] ?? '') === strtolower($source)) {
                    $primary = $s;
                    break;
                }
            }
            foreach ($svids as $s) {
                if ($s !== $primary) {
                    $drop[$itemtype . '|' . $itemsId . '|' . $s] = sprintf('Paquet binaire du paquet source « %s », comme « %s » : mêmes avis, suivi sur une seule ligne', $source, $names[$primary] ?? '?');
                }
            }
        }
        $this->stats['same_source'] = count($drop);
        return $drop;
    }

    private function attachAndTrack(array $linksByVersion): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $seen = [];
        $n = 0;
        $sameSource = $this->sameSourcePackages($linksByVersion);
        $this->superseded += $sameSource;
        $this->begin();
        $flush = function (int $svid, array $fs) use (&$seen, &$n, $linksByVersion, $DB, $sameSource): void {
            $links = array_values(array_filter($linksByVersion[$svid] ?? [], static fn($l) => !isset($sameSource[$l['itemtype'] . '|' . $l['items_id'] . '|' . $svid])));
            if ($links === [] || $fs === []) {
                return;
            }
            // Résultats qui dépendent du système du poste : agrégés par famille d'OS
            $byFam = array_filter($fs, static fn($f) => !empty($f['os_status'])) !== [];
            $aggFor = static function (?string $fam) use ($fs, $byFam): ?array {
                if (!$byFam) {
                    return self::aggregate($fs);
                }
                $sub = [];
                foreach ($fs as $f) {
                    if (!empty($f['os_status'])) {
                        $map = [];
                        foreach (explode(',', (string) $f['os_status']) as $pair) {
                            [$k, $v] = array_pad(explode(':', $pair, 2), 2, '');
                            $map[$k] = $v;
                        }
                        $st = $map[(string) $fam] ?? $f['status'];
                        if (!in_array($st, ['established', 'to_check', 'not_evaluated'], true)) {
                            continue; // pas concerné sur ce système
                        }
                        $f['status'] = $st;
                    }
                    $sub[] = $f;
                }
                return $sub === [] ? null : self::aggregate($sub);
            };
            $aggCache = [];
            $agg = $aggFor(null);
            $existing = [];
            foreach ($DB->request(['FROM' => self::T_ITEMS, 'WHERE' => ['track_key' => 'sv:' . $svid]]) as $r) {
                $existing[$r['itemtype'] . '|' . $r['items_id']] = $r;
            }
            foreach ($links as $l) {
                if (++$n % 1000 === 0) {
                    $this->commit();
                    $this->begin();
                }
                if ($byFam) {
                    $fam = Evaluator::osFamily((string) ($l['os'] ?? ''));
                    $agg = $aggCache[$fam] ??= ($aggFor($fam) ?? false);
                    if ($agg === false) {
                        continue; // aucune faille pour le système de ce poste
                    }
                }
                $row = $existing[$l['itemtype'] . '|' . $l['items_id']] ?? null;
                $data = ['entities_id' => $l['entities_id'], 'inventory_date' => $l['last_inventory_update'], 'softwareversions_id' => $svid,
                    'plugin_vulnwatch_findings_id' => $agg['lead']['id'], 'plugin_vulnwatch_cves_id' => $agg['lead']['plugin_vulnwatch_cves_id'],
                    'cve_list' => $agg['cve_list'], 'cve_count' => $agg['cve_count'], 'kev_count' => $agg['kev_count'], 'target_version' => $agg['target_version'], 'is_hint' => $agg['is_hint']];
                if (!$row) {
                    // Même logiciel déjà corrigé sur cet actif puis de nouveau vulnérable (autre version) : régression
                    $wasFixed = $agg['status'] !== 'not_evaluated'
                        && self::relatedRows($l['itemtype'], (int) $l['items_id'], 'fixed', (int) $agg['lead']['softwares_id'], (string) $agg['cve_list'], 0) !== [];
                    if ($wasFixed) {
                        $data['is_regression'] = 1;
                        $data['date_regression'] = $this->now;
                        $this->stats['regressions']++;
                        Logger::log(sprintf('Régression : %s #%d, logiciel #%d', $l['itemtype'], $l['items_id'], $agg['lead']['softwares_id']));
                    }
                    $DB->insert(self::T_ITEMS, ['itemtype' => $l['itemtype'], 'items_id' => $l['items_id'], 'track_key' => 'sv:' . $svid] + $data
                        + ['state' => 'active', 'date_first_seen' => $this->now, 'date_last_seen' => $this->now]);
                    $this->stats['attached']++;
                    $seen[(int) $DB->insertId()] = true;
                    continue;
                }
                $seen[(int) $row['id']] = true;
                if ($row['state'] !== 'active') {
                    $data += ['state' => 'active', 'fix_kind' => null, 'fix_detail' => null, 'date_fixed' => null];
                    if ($row['state'] === 'fixed' && $agg['status'] !== 'not_evaluated') {
                        $data['is_regression'] = 1;
                        $data['date_regression'] = $this->now; // chaque réapparition est une nouvelle occurrence
                        $this->stats['regressions']++;
                        Logger::log(sprintf('Régression : %s #%d, version #%d', $l['itemtype'], $l['items_id'], $svid));
                    }
                } elseif ($l['last_inventory_update'] !== null && self::sameRow($row, $data)) {
                    continue; // rien n'a changé : aucune écriture
                }
                // date_last_seen ne sert que pour un actif sans date d'inventaire : tenue à jour dans ce cas
                $data['date_last_seen'] = $this->now;
                $DB->update(self::T_ITEMS, $data, ['id' => $row['id']]);
            }
        };
        // Résultats à suivre, version par version (lus par pages, jamais tous en mémoire)
        $last = 0;
        $cur = null;
        $fs = [];
        do {
            $page = iterator_to_array($DB->request(['SELECT' => ['f.id', 'f.plugin_vulnwatch_cves_id', 'f.softwareversions_id', 'f.softwares_id', 'f.status', 'f.fixed_version', 'f.version_found', 'f.source', 'f.os_status',
                'c.is_kev', 'c.cvss_score', 'c.epss_score', 'c.cve_id'],
                'FROM' => self::T_FINDINGS . ' AS f', 'INNER JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['f' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]],
                'WHERE' => ['f.softwareversions_id' => ['>', $last], 'f.status' => ['established', 'to_check', 'not_evaluated'], 'NOT' => ['f.source' => 'msrc']],
                'ORDER' => ['f.softwareversions_id', 'f.id'], 'LIMIT' => 20000]), false);
            // La page s'arrête en fin de version : la dernière version, peut-être incomplète, est relue à la page suivante
            $full = count($page) === 20000;
            if ($full) {
                $lastSv = (int) end($page)['softwareversions_id'];
                $page = array_values(array_filter($page, static fn($f) => (int) $f['softwareversions_id'] !== $lastSv));
                if ($page === []) {
                    // une seule version remplit la page : tout lire pour elle
                    $page = iterator_to_array($DB->request(['SELECT' => ['f.id', 'f.plugin_vulnwatch_cves_id', 'f.softwareversions_id', 'f.softwares_id', 'f.status', 'f.fixed_version', 'f.version_found', 'f.source', 'f.os_status',
                        'c.is_kev', 'c.cvss_score', 'c.epss_score', 'c.cve_id'],
                        'FROM' => self::T_FINDINGS . ' AS f', 'INNER JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['f' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]],
                        'WHERE' => ['f.softwareversions_id' => $lastSv, 'f.status' => ['established', 'to_check', 'not_evaluated'], 'NOT' => ['f.source' => 'msrc']]]), false);
                }
            }
            foreach ($page as $f) {
                $sv = (int) $f['softwareversions_id'];
                if ($cur !== null && $sv !== $cur) {
                    $flush($cur, $fs);
                    $fs = [];
                }
                $cur = $sv;
                $fs[] = $f;
                $last = $sv;
            }
        } while ($full);
        if ($cur !== null) {
            $flush($cur, $fs);
        }
        $this->commit();

        // Rattachements actifs non revus : déterminer pourquoi
        foreach ($DB->request(['SELECT' => ['i.*', 'f.status AS fstatus', 'f.softwares_id', 'f.softwareversions_id', 'f.version_found', 'f.plugin_vulnwatch_mappings_id', 'm.name_norm', 'm.manufacturer_norm', 'm.status AS mstatus'],
            'FROM' => self::T_ITEMS . ' AS i', 'INNER JOIN' => [self::T_FINDINGS . ' AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
            'LEFT JOIN' => [self::T_MAPPINGS . ' AS m' => ['ON' => ['f' => 'plugin_vulnwatch_mappings_id', 'm' => 'id']]],
            'WHERE' => ['i.state' => ['active', 'unverified'], 'NOT' => ['f.source' => 'msrc']]]) as $i) {
            if (isset($seen[$i['id']])) {
                continue;
            }
            $upd = $this->decideDisappeared($i);
            $DB->update(self::T_ITEMS, $upd, ['id' => $i['id']]);
        }
    }

    /** @return array<string,mixed> */
    private function decideDisappeared(array $i): array
    {
        if ($i['fstatus'] === 'not_affected' && isset($this->staleMappings[(int) ($i['plugin_vulnwatch_mappings_id'] ?? 0)])) {
            $this->stats['closed']++;
            return ['state' => 'closed', 'fix_kind' => 'mapping_stale', 'fix_detail' => 'Association logiciel → produit plus proposée par l\'analyse (nom, éditeur ou dictionnaire modifié)', 'date_fixed' => $this->now];
        }
        if ($i['fstatus'] === 'not_affected' && ($i['mstatus'] ?? null) === 'proposed') {
            $this->stats['closed']++;
            return ['state' => 'closed', 'fix_kind' => 'mapping_pending', 'fix_detail' => 'Association seulement proposée : pas d\'alerte tant qu\'elle n\'est pas validée', 'date_fixed' => $this->now];
        }
        if ($i['fstatus'] === 'not_affected') {
            $this->stats['closed']++;
            return ['state' => 'closed', 'fix_kind' => 'source_update', 'fix_detail' => 'La source ne considère plus cette version comme affectée', 'date_fixed' => $this->now];
        }
        if ($i['fstatus'] === 'rejected') {
            $this->stats['closed']++;
            return ['state' => 'closed', 'fix_kind' => 'mapping_rejected', 'fix_detail' => 'Association rejetée par un administrateur', 'date_fixed' => $this->now];
        }
        $newer = $this->superseded[$i['itemtype'] . '|' . $i['items_id'] . '|' . (int) $i['softwareversions_id']] ?? null;
        if ($newer !== null) {
            // Ancienne installation restée dans l'inventaire : le suivi passe sur la version la plus récente
            $this->carryCampaign($i);
            $this->stats['closed']++;
            return ['state' => 'closed', 'fix_kind' => 'superseded', 'fix_detail' => mb_substr($newer, 0, 255),
                'date_fixed' => $this->now];
        }
        $asset = Inventory::assetState($i['itemtype'], (int) $i['items_id']);
        if (!$asset['exists'] || $asset['deleted']) {
            $this->stats['closed']++;
            return ['state' => 'out_of_scope', 'fix_detail' => 'Actif supprimé ou mis à la corbeille', 'date_fixed' => null];
        }
        if (Inventory::isExcluded($asset)) {
            $this->stats['closed']++;
            return ['state' => 'out_of_scope', 'fix_detail' => 'Actif exclu de l\'analyse (statut GLPI exclu ou inventaire trop ancien) : voir la liste des actifs exclus', 'date_fixed' => null];
        }
        $newer = $asset['last_inventory_update'] !== null && $i['inventory_date'] !== null
            ? strtotime($asset['last_inventory_update']) > strtotime($i['inventory_date'])
            : $asset['last_inventory_update'] !== null && $i['inventory_date'] === null && strtotime($asset['last_inventory_update']) > strtotime($i['date_last_seen']);
        if (!$newer || Inventory::isStale($asset['last_inventory_update'])) {
            $this->stats['unverified']++;
            return ['state' => 'unverified', 'fix_detail' => $newer
                ? 'Version disparue mais inventaire trop ancien pour confirmer'
                : 'Version disparue sans nouvel inventaire (modification manuelle ?) : correction non confirmée'];
        }
        // Même logiciel = même nom et éditeur normalisés (GLPI peut recréer le logiciel dans une autre entité)
        $others = Inventory::versionsOfSoftwareOnItem((int) $i['softwares_id'], $i['itemtype'], (int) $i['items_id'], $i['name_norm'] ?? null, $i['manufacturer_norm'] ?? null);
        if ($others !== []) {
            $names = array_column($others, 'name');
            if (in_array(trim((string) $i['version_found']), array_map('trim', $names), true)) {
                $this->carryCampaign($i, true);
                // Même version toujours présente : GLPI a recréé l'enregistrement logiciel (ex. autre entité).
                // Ce n'est pas une correction ; le suivi continue sur le nouvel enregistrement.
                $this->stats['closed']++;
                return ['state' => 'closed', 'fix_kind' => null, 'fix_detail' => 'Même version toujours installée (enregistrement logiciel recréé par GLPI) : suivi repris sur le nouvel enregistrement',
                    'date_fixed' => null];
            }
            $comparable = array_filter($names, static fn($n) => VersionComparator::isComparable($n));
            if ($comparable === []) {
                $this->stats['unverified']++;
                return ['state' => 'unverified', 'fix_detail' => 'Nouvelle version sans numéro exploitable : ' . implode(', ', $names)];
            }
            /** @var \DBmysql $DB */
            global $DB;
            if ($this->otherActiveRows($i) !== []) {
                $this->carryCampaign($i);
                $this->stats['closed']++;
                return ['state' => 'closed', 'fix_kind' => 'updated', 'fix_detail' => mb_substr('Mis à jour (' . $i['version_found'] . ' → ' . implode(', ', $names) . ') mais la nouvelle version reste concernée', 0, 255),
                    'date_fixed' => $this->now, 'inventory_date' => $asset['last_inventory_update']];
            }
            $this->stats['fixed']++;
            return ['state' => 'fixed', 'fix_kind' => 'updated', 'fix_detail' => mb_substr($i['version_found'] . ' → ' . implode(', ', $names), 0, 255),
                'date_fixed' => $this->now, 'inventory_date' => $asset['last_inventory_update']];
        }
        if ($i['fstatus'] === 'not_evaluated') {
            // Logiciel retiré, mais il n'avait jamais été évalué : on ne parle pas de correction
            $this->stats['closed']++;
            return ['state' => 'closed', 'fix_kind' => 'removed', 'fix_detail' => 'Logiciel retiré (n\'avait pas pu être évalué)', 'date_fixed' => $this->now];
        }
        $this->stats['fixed']++;
        return ['state' => 'fixed', 'fix_kind' => 'removed', 'fix_detail' => 'Logiciel retiré (absent de l\'inventaire du ' . $asset['last_inventory_update'] . ')',
            'date_fixed' => $this->now, 'inventory_date' => $asset['last_inventory_update']];
    }

    /**
     * Le suivi continue sur un autre rattachement (nouvelle version encore concernée, enregistrement
     * recréé) : il reste dans la campagne, sinon le ticket croirait l'actif corrigé.
     */
    /** Autres lignes actives du même logiciel sur le même actif (nouvelle version encore vulnérable). @return list<int> */
    private function otherActiveRows(array $i): array
    {
        return self::relatedRows($i['itemtype'], (int) $i['items_id'], 'active', (int) $i['softwares_id'], (string) ($i['cve_list'] ?? ''), (int) $i['id']);
    }

    /**
     * Lignes d'un actif qui suivent « la même chose » : même logiciel, ou au moins une CVE en commun
     * (GLPI peut recréer le logiciel sous un autre identifiant, dans une autre entité par exemple).
     * @return list<int>
     */
    private static function relatedRows(string $itemtype, int $itemsId, string $state, int $softwaresId, string $cveList, int $exceptId): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $mine = array_flip(array_filter(explode(',', $cveList)));
        $out = [];
        foreach ($DB->request(['SELECT' => ['i.id', 'i.cve_list', 'f.softwares_id'], 'FROM' => self::T_ITEMS . ' AS i',
            'INNER JOIN' => [self::T_FINDINGS . ' AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
            'WHERE' => ['i.itemtype' => $itemtype, 'i.items_id' => $itemsId, 'i.state' => $state, 'i.track_key' => ['LIKE', 'sv:%'], 'NOT' => ['i.id' => $exceptId]]]) as $r) {
            $same = $softwaresId > 0 && (int) $r['softwares_id'] === $softwaresId;
            if (!$same) {
                foreach (explode(',', (string) $r['cve_list']) as $c) {
                    if ($c !== '' && isset($mine[$c])) {
                        $same = true;
                        break;
                    }
                }
            }
            if ($same) {
                $out[] = (int) $r['id'];
            }
        }
        return $out;
    }

    private function carryCampaign(array $i, bool $sameVersion = false): void
    {
        /** @var \DBmysql $DB */
        global $DB;
        $ids = $this->otherActiveRows($i);
        if ($ids === []) {
            return;
        }
        $target = ['id' => $ids];
        if ((int) ($i['plugin_vulnwatch_campaigns_id'] ?? 0) > 0) {
            $DB->update(self::T_ITEMS, ['plugin_vulnwatch_campaigns_id' => (int) $i['plugin_vulnwatch_campaigns_id'], 'other_campaigns' => $i['other_campaigns'] ?? null],
                $target + ['plugin_vulnwatch_campaigns_id' => 0]);
        }
        // Même version, simple enregistrement recréé : une correction déclarée reste valable
        if ($sameVersion && ($i['attest_kind'] ?? '') !== '') {
            $keep = ['attest_kind', 'attest_reason', 'attest_users_id', 'attest_date', 'attest_version', 'attest_inventory_date', 'attest_validator_id', 'attest_validation_date'];
            $DB->update(self::T_ITEMS, array_intersect_key($i, array_flip($keep)), $target + ['attest_kind' => '']);
            $DB->update(self::T_ITEMS, ['attest_kind' => '', 'attest_reason' => null, 'attest_users_id' => 0, 'attest_date' => null, 'attest_version' => null,
                'attest_inventory_date' => null, 'attest_validator_id' => 0, 'attest_validation_date' => null], ['id' => $i['id']]);
        }
    }

    /** CVE KEV sans aucun critère de version, indexées par nom de produit normalisé. @return array<string, list<array<string,mixed>>> */
    /** Critère sans plage ni version précise (« toutes versions »). */
    public static function unbounded(array $c): bool
    {
        foreach (['version_start_including', 'version_start_excluding', 'version_end_including', 'version_end_excluding'] as $k) {
            if (($c[$k] ?? null) !== null && $c[$k] !== '') {
                return false;
            }
        }
        return in_array((string) ($c['cpe_version'] ?? '*'), ['*', '-', ''], true);
    }

    /**
     * Résultats inutiles jamais rattachés à un actif (aucun suivi, aucune alerte, aucun ticket : seuls les
     * rattachements sont liés aux campagnes et aux acceptations de risque) :
     * - « non affecté » ;
     * - « non évalué » dû à l'écriture des versions par la source (années d'Office, de SQL Server…), hors CVE
     *   exploitées (KEV) ou critiques (CVSS ≥ 9) : une ligne par CVE × version installée ;
     * - résultats d'une version de logiciel supprimée de GLPI.
     * Supprimés par lots de 1 000, pendant au plus $seconds secondes (0 = jusqu'au bout). Résultats Windows (msrc) exclus.
     */
    public static function purge(int $seconds = 600, ?callable $progress = null): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        $start = time();
        $total = 0;
        $keep = [];
        foreach ($DB->request(['SELECT' => 'id', 'FROM' => 'glpi_plugin_vulnwatch_cves', 'WHERE' => ['OR' => ['is_kev' => 1, 'cvss_score' => ['>=', 9]]]]) as $r) {
            $keep[(int) $r['id']] = true;
        }
        $last = 0;
        do {
            $page = iterator_to_array($DB->request(['SELECT' => ['f.id', 'f.status', 'f.plugin_vulnwatch_cves_id', 'v.id AS vid',
                new \Glpi\DBAL\QueryExpression('LEFT(' . $DB->quoteName('f.reasons') . ', 48) AS ' . $DB->quoteName('r'))], 'FROM' => self::T_FINDINGS . ' AS f',
                'LEFT JOIN' => [self::T_ITEMS . ' AS i' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']],
                    'glpi_softwareversions AS v' => ['ON' => ['v' => 'id', 'f' => 'softwareversions_id']]],
                'WHERE' => ['f.id' => ['>', $last], 'i.id' => null, 'NOT' => ['f.source' => 'msrc']],
                'ORDER' => 'f.id', 'LIMIT' => 20000]), false);
            $ids = [];
            foreach ($page as $f) {
                $last = (int) $f['id'];
                if ($f['status'] === 'not_affected' || $f['vid'] === null
                    || ($f['status'] === 'not_evaluated' && !isset($keep[(int) $f['plugin_vulnwatch_cves_id']])
                        && preg_match('/^\\["(La source désigne les versions par année|Borne de la source non comparable|Version de la source non comparable)/u', (string) $f['r']))) {
                    $ids[] = (int) $f['id'];
                }
            }
            foreach (array_chunk($ids, 1000) as $chunk) {
                $DB->delete(self::T_FINDINGS, ['id' => $chunk]);
            }
            $total += count($ids);
            if ($progress !== null) {
                $progress($total, $last);
            }
        } while (count($page) === 20000 && ($seconds === 0 || time() - $start < $seconds));
        return $total;
    }

    private const CVE_REJECTED = 1;
    private const CVE_OLD_NOT_KEV = 2;
    private const CVE_SEVERE = 4; // KEV ou CVSS >= 9
    private const CVE_KEV = 8;

    /**
     * Drapeaux par CVE : rejetée ; publiée il y a plus de 2 ans et absente du catalogue KEV (une telle CVE
     * sans aucune borne de version ne produit plus d'alerte, voir Evaluator). @return array<int,int>
     */
    private function cveMeta(): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $out = [];
        $old = date('Y-m-d H:i:s', strtotime('-2 years'));
        foreach ($DB->request(['SELECT' => ['id', 'vuln_status', 'date_published', 'is_kev', 'cvss_score',
            new \Glpi\DBAL\QueryExpression('LEFT(' . $DB->quoteName('description') . ', 16) AS ' . $DB->quoteName('description'))], 'FROM' => 'glpi_plugin_vulnwatch_cves']) as $r) {
            $f = 0;
            if (strcasecmp((string) $r['vuln_status'], 'Rejected') === 0 || str_starts_with(ltrim((string) $r['description']), '** REJECT **')) {
                $f |= self::CVE_REJECTED;
            }
            if (!(int) $r['is_kev'] && $r['date_published'] !== null && $r['date_published'] < $old) {
                $f |= self::CVE_OLD_NOT_KEV;
            }
            if ((int) $r['is_kev']) {
                $f |= self::CVE_KEV;
            }
            if ((int) $r['is_kev'] || (float) $r['cvss_score'] >= 9) {
                $f |= self::CVE_SEVERE;
            }
            if ($f !== 0) {
                $out[(int) $r['id']] = $f;
            }
        }
        return $out;
    }

    /** Produit Microsoft livré avec Windows et corrigé par ses mises à jour mensuelles. */
    public static function isWindowsComponent(string $vendor, string $product): bool
    {
        if (!str_contains(mb_strtolower($vendor), 'microsoft')) {
            return false;
        }
        return (bool) preg_match('/^(windows|win32k|internet explorer|ie\b|directx|direct ?x|media player|windows media|\.?net framework|mshtml|jscript|vbscript|scripting engine|smb|kernel|graphics component|common log file|print spooler|mshta|msxml|wordpad|xps)/i', trim($product));
    }

    private function kevHints(): array
    {
        if (Config::get('kev_name_hints') === 'hide') {
            return []; // réglage : pas d'indices par le nom
        }
        /** @var \DBmysql $DB */
        global $DB;
        $out = [];
        foreach ($DB->request([
            'SELECT' => ['c.id', 'c.cve_id', 'c.kev_vendor', 'c.kev_product', 'c.date_published', 'c.nvd_status', 'c.cve5_status'],
            'FROM' => 'glpi_plugin_vulnwatch_cves AS c',
            'LEFT JOIN' => [self::T_CRITERIA . ' AS k' => ['ON' => ['k' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]],
            'WHERE' => ['c.is_kev' => 1, 'NOT' => ['c.kev_product' => null], 'k.id' => null],
        ]) as $r) {
            // Seulement pour une CVE récente (2 ans) que les sources ont déjà consultée sans y trouver de versions.
            // Une vieille faille (CVE-2010-0249 sur Internet Explorer 6 à 8) sans critères chargés n'en dit rien
            // sur la version installée aujourd'hui (IE 11) : pas de rapprochement par le nom.
            $year = (int) substr((string) $r['cve_id'], 4, 4);
            $published = $r['date_published'] !== null ? strtotime((string) $r['date_published']) : mktime(0, 0, 0, 1, 1, $year ?: 1999);
            if ($published < strtotime('-2 years')) {
                continue;
            }
            if (!in_array($r['nvd_status'], ['ok', 'not_found'], true) && $r['cve5_status'] !== 'ok') {
                continue; // sources pas encore interrogées : on attend leurs plages de versions
            }
            $prod = Normalizer::softwareName((string) $r['kev_product']);
            if (mb_strlen($prod) < 3) {
                continue; // nom trop court pour être fiable
            }
            // Composants de Windows (Internet Explorer, DirectX, Lecteur Windows Media, .NET Framework intégré…) :
            // ils relèvent des bulletins Microsoft, pas d'un rapprochement par le nom
            if (self::isWindowsComponent((string) $r['kev_vendor'], (string) $r['kev_product'])) {
                continue;
            }
            $out[$prod][] = $r + ['vendor_norm' => Normalizer::manufacturer((string) $r['kev_vendor']), 'product_norm' => $prod];
        }
        return $out;
    }

    /**
     * Correspondance stricte : même produit (nom normalisé, ou produit CPE d'une association non rejetée)
     * ET même éditeur. @return array<int, array<string,mixed>> par CVE
     */
    private function kevHintsFor(array $kevHints, string $nameNorm, string $manufNorm, array $mappings): array
    {
        if ($kevHints === []) {
            return [];
        }
        $candidates = [$nameNorm => true];
        $vendors = [$manufNorm => true];
        foreach ($mappings as $m) {
            if ($m['status'] === 'rejected') {
                continue;
            }
            $candidates[Normalizer::softwareName(str_replace('_', ' ', (string) $m['product']))] = true;
            $vendors[Normalizer::manufacturer(str_replace('_', ' ', (string) $m['vendor']))] = true;
        }
        $out = [];
        foreach (array_keys($candidates) as $c) {
            foreach ($kevHints[$c] ?? [] as $k) {
                $vendorOk = false;
                foreach (array_keys($vendors) as $v) {
                    if ($v !== '' && $k['vendor_norm'] !== '' && (str_contains($v, $k['vendor_norm']) || str_contains($k['vendor_norm'], $v))) {
                        $vendorOk = true;
                        break;
                    }
                }
                if (!$vendorOk) {
                    continue;
                }
                $out[(int) $k['id']] = [
                    'status' => 'to_check', 'confidence' => 30, 'fixed_version' => null, 'criteria_id' => 0, 'source' => 'kev_name',
                    'rule_text' => sprintf('CISA KEV : %s %s, activement exploitée, sans plage de versions publiée', $k['kev_vendor'], $k['kev_product']),
                    'reasons' => [
                        'Produit reconnu par son nom et son éditeur dans le catalogue des failles exploitées (CISA KEV)',
                        'Aucune source ne publie encore les versions concernées : peut-être concerné, à vérifier dans le bulletin de l\'éditeur',
                    ],
                ];
            }
        }
        return $out;
    }
}
