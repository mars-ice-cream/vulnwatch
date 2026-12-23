<?php

namespace GlpiPlugin\Vulnwatch;

use GlpiPlugin\Vulnwatch\Matching\Dictionary;
use GlpiPlugin\Vulnwatch\Matching\Normalizer;
use Session;

/**
 * Relecture des associations logiciel → produit CPE par un assistant IA (outils glpi_vulnwatch_* du plugin GLPI MCP).
 *
 * Règles :
 *  - l'assistant donne un AVIS (accord ou rejet argumenté) ; il ne prend jamais de décision : le statut
 *    « validée » ou « rejetée » ne se pose que par une personne dans VulnWatch > Associations ;
 *  - une décision humaine n'est jamais modifiée ni contredite en base ;
 *  - une nouvelle association proposée par l'assistant entre au statut « proposée » (résultats « À vérifier »
 *    seulement), comme une association devinée par l'analyse ;
 *  - les données lues ne contiennent que des noms de logiciels, éditeurs, versions et produits CPE :
 *    ni machine, ni entité, ni personne.
 *
 * Les droits sont vérifiés par l'appelant (plugin_vulnwatch_config : lecture, ou modification pour un avis).
 */
final class AiReview
{
    public const T = 'glpi_plugin_vulnwatch_mappings';
    public const VERDICTS = ['accept', 'reject'];
    /** Motif enregistré (jamais traduit : l'analyse s'en sert pour reconnaître ces propositions). */
    public const PROPOSED_REASON = "Proposée par l'assistant IA";
    private const CPE_RX = '/^[a-z0-9_\-.\\\\+&!~\/]{1,128}$/';

    /** Logiciels non reconnus : nom, éditeur, versions vues et nombre d'actifs (entités visibles seulement). */
    public static function unmapped(int $limit = 100): array
    {
        return array_slice(MappingExchange::unmapped(max(1, min(300, $limit))), 0, max(1, min(300, $limit)));
    }

    /**
     * Associations en attente : proposées (et, à la demande, automatiques), avec l'avis déjà donné.
     * @return list<array<string,mixed>>
     */
    public static function pending(bool $withAuto = false, int $limit = 100, int $offset = 0): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $out = [];
        foreach ($DB->request([
            'FROM' => self::T,
            'WHERE' => ['status' => $withAuto ? ['proposed', 'auto'] : ['proposed']],
            'ORDER' => ['confidence DESC', 'sample_name'],
            'START' => max(0, $offset), 'LIMIT' => max(1, min(300, $limit)),
        ]) as $m) {
            $out[] = self::row($m);
        }
        return $out;
    }

    public static function countPending(bool $withAuto = false): int
    {
        /** @var \DBmysql $DB */
        global $DB;
        return (int) $DB->request(['COUNT' => 'c', 'FROM' => self::T, 'WHERE' => ['status' => $withAuto ? ['proposed', 'auto'] : ['proposed']]])->current()['c'];
    }

    /** @return array<string,mixed> */
    public static function row(array $m): array
    {
        return [
            'id' => (int) $m['id'],
            'logiciel' => (string) $m['sample_name'], 'nom_normalisé' => (string) $m['name_norm'],
            'éditeur' => (string) $m['sample_manufacturer'],
            'cpe' => $m['vendor'] . ':' . $m['product'],
            'statut' => (string) $m['status'], 'confiance' => (int) $m['confidence'], 'raison' => (string) $m['reason'],
            'avis_ia' => ($m['ai_verdict'] ?? '') === '' ? null : [
                'avis' => $m['ai_verdict'] === 'accept' ? 'accord' : 'rejet',
                'motif' => (string) $m['ai_reason'], 'date' => $m['ai_date'], 'client' => (string) $m['ai_client'],
            ],
        ];
    }

    /**
     * Le produit vendor:product existe-t-il dans les CVE déjà collectées ? Plages de versions connues,
     * sinon produits proches (même vendor ou nom de produit voisin).
     * @return array<string,mixed>
     */
    public static function cpeLookup(string $vendor, string $product): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $vendor = strtolower(trim($vendor));
        $product = strtolower(trim($product));
        if (!preg_match(self::CPE_RX, $vendor) || !preg_match(self::CPE_RX, $product)) {
            throw new \InvalidArgumentException('vendor et product au format CPE (minuscules, chiffres, _ - . + & ! ~).');
        }
        $C = 'glpi_plugin_vulnwatch_criteria';
        $where = ['vendor' => $vendor, 'product' => $product, 'is_vulnerable' => 1];
        $nCve = (int) $DB->request(['SELECT' => [new \Glpi\DBAL\QueryExpression('COUNT(DISTINCT ' . $DB->quoteName('plugin_vulnwatch_cves_id') . ') AS ' . $DB->quoteName('c'))],
            'FROM' => $C, 'WHERE' => $where])->current()['c'];
        $res = [
            'cpe' => "$vendor:$product",
            'dans_les_cve_collectées' => $nCve > 0,
            'nombre_de_cve' => $nCve,
            'dans_le_dictionnaire_du_plugin' => Dictionary::hasCpe($vendor, $product),
        ];
        if ($nCve > 0) {
            $ranges = [];
            foreach ($DB->request(['SELECT' => ['cpe_version', 'version_start_including', 'version_start_excluding', 'version_end_including', 'version_end_excluding'],
                'DISTINCT' => true, 'FROM' => $C, 'WHERE' => $where, 'LIMIT' => 40]) as $r) {
                $ranges[] = self::rangeLabel($r);
            }
            $res['plages_de_versions_vulnérables'] = array_values(array_unique($ranges));
            $res['cve_récentes'] = [];
            foreach ($DB->request(['SELECT' => ['c.cve_id', 'c.date_published'], 'DISTINCT' => true, 'FROM' => $C . ' AS k',
                'INNER JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['k' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]],
                'WHERE' => ['k.vendor' => $vendor, 'k.product' => $product, 'k.is_vulnerable' => 1], 'ORDER' => 'c.date_published DESC', 'LIMIT' => 10]) as $r) {
                $res['cve_récentes'][] = $r['cve_id'];
            }
        } else {
            // Produits voisins : même vendor, ou nom de produit qui contient ou est contenu
            $near = [];
            $tok = $DB->escape(str_replace(['%', '_'], ['\\%', '\\_'], $product));
            foreach ($DB->request(['SELECT' => ['vendor', 'product', new \Glpi\DBAL\QueryExpression('COUNT(DISTINCT ' . $DB->quoteName('plugin_vulnwatch_cves_id') . ') AS ' . $DB->quoteName('n'))],
                'FROM' => $C,
                'WHERE' => ['is_vulnerable' => 1, 'OR' => ['vendor' => $vendor, 'product' => ['LIKE', '%' . $tok . '%']]],
                'GROUPBY' => ['vendor', 'product'], 'ORDER' => 'n DESC', 'LIMIT' => 15]) as $r) {
                $near[] = ['cpe' => $r['vendor'] . ':' . $r['product'], 'nombre_de_cve' => (int) $r['n']];
            }
            $res['produits_proches'] = $near;
            $res['note'] = "Absent des CVE collectées par cette instance : soit le produit n'a pas de CVE récentes, soit le nom CPE est différent "
                . '(voir les produits proches). Ne pas en déduire que le produit est sûr.';
        }
        return $res;
    }

    private static function rangeLabel(array $r): string
    {
        $parts = [];
        if (($r['cpe_version'] ?? '*') !== '*' && ($r['cpe_version'] ?? '') !== '' && $r['cpe_version'] !== '-') {
            return 'version ' . $r['cpe_version'];
        }
        if ($r['version_start_including']) {
            $parts[] = '≥ ' . $r['version_start_including'];
        }
        if ($r['version_start_excluding']) {
            $parts[] = '> ' . $r['version_start_excluding'];
        }
        if ($r['version_end_including']) {
            $parts[] = '≤ ' . $r['version_end_including'];
        }
        if ($r['version_end_excluding']) {
            $parts[] = '< ' . $r['version_end_excluding'];
        }
        return $parts === [] ? 'toutes versions' : implode(' et ', $parts);
    }

    /**
     * Normalise et contrôle un avis, sans rien écrire : ce qui se passera.
     * @return array{key:array<string,string>, verdict:string, reason:string, sample_name:string, sample_manufacturer:string, row:?array, action:string}
     */
    public static function prepare(array $in): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $sample = trim((string) ($in['software_name'] ?? ''));
        $sampleManuf = trim((string) ($in['manufacturer'] ?? ''));
        $name = Normalizer::softwareName($sample);
        $manuf = Normalizer::manufacturer($sampleManuf);
        $vendor = strtolower(trim((string) ($in['vendor'] ?? '')));
        $product = strtolower(trim((string) ($in['product'] ?? '')));
        $verdict = (string) ($in['verdict'] ?? '');
        $reason = trim((string) ($in['reason'] ?? ''));
        if ($name === '') {
            throw new \InvalidArgumentException('Nom du logiciel (tel qu\'inventorié) obligatoire.');
        }
        if (!preg_match(self::CPE_RX, $vendor) || !preg_match(self::CPE_RX, $product)) {
            throw new \InvalidArgumentException('vendor et product au format CPE (minuscules, chiffres, _ - . + & ! ~).');
        }
        if (!in_array($verdict, self::VERDICTS, true)) {
            throw new \InvalidArgumentException('Avis : accept ou reject.');
        }
        if (mb_strlen($reason) < 10) {
            throw new \InvalidArgumentException('Motif obligatoire (10 caractères au moins) : il sera lu par la personne qui décide.');
        }
        $key = ['name_norm' => mb_substr($name, 0, 255), 'manufacturer_norm' => mb_substr($manuf, 0, 255), 'vendor' => $vendor, 'product' => $product];
        $row = $DB->request(['FROM' => self::T, 'WHERE' => $key])->current() ?: null;
        if ($row !== null && in_array($row['status'], ['validated', 'rejected'], true)) {
            throw new \RuntimeException(sprintf(__('Association %s → %s:%s déjà %s par une personne : un avis de l\'assistant ne s\'ajoute pas à une décision humaine.', 'vulnwatch'),
                $row['sample_name'], $vendor, $product, $row['status'] === 'validated' ? 'validée' : 'rejetée'));
        }
        if ($row === null && $verdict === 'reject') {
            throw new \RuntimeException(sprintf(__('Aucune association %s → %s:%s à rejeter.', 'vulnwatch'), $sample, $vendor, $product));
        }
        return [
            'key' => $key, 'verdict' => $verdict, 'reason' => mb_substr($reason, 0, 1000),
            'sample_name' => mb_substr($sample, 0, 255), 'sample_manufacturer' => mb_substr($sampleManuf, 0, 255),
            'row' => $row,
            'action' => $row === null ? 'nouvelle association proposée' : ('avis ' . ($verdict === 'accept' ? "d'accord" : 'de rejet') . ' sur une association ' . ($row['status'] === 'auto' ? 'automatique' : 'proposée')),
        ];
    }

    /**
     * Enregistre l'avis. Retourne la ligne et l'état précédent (pour l'annulation).
     * @return array{row:array<string,mixed>, undo:array<string,mixed>}
     */
    public static function record(array $in, string $client): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $p = self::prepare($in);
        $now = $_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s');
        // Identifiant de cet avis : une annulation ne vaut que tant qu'il est le dernier avis donné
        $opId = bin2hex(random_bytes(16));
        $ai = ['ai_verdict' => $p['verdict'], 'ai_reason' => $p['reason'], 'ai_users_id' => (int) Session::getLoginUserID(),
            'ai_client' => mb_substr($client, 0, 255), 'ai_date' => $now, 'ai_op' => $opId, 'date_mod' => $now];
        if ($p['row'] === null) {
            $DB->insert(self::T, $p['key'] + $ai + [
                'sample_name' => $p['sample_name'], 'sample_manufacturer' => $p['sample_manufacturer'],
                'status' => 'proposed', 'confidence' => 50, 'reason' => self::PROPOSED_REASON, 'date_creation' => $now,
            ]);
            $id = (int) $DB->insertId();
            $undo = ['id' => $id, 'inserted' => true, 'op' => $opId];
        } else {
            $id = (int) $p['row']['id'];
            $undo = ['id' => $id, 'inserted' => false, 'op' => $opId];
            foreach (['ai_verdict', 'ai_reason', 'ai_users_id', 'ai_client', 'ai_date', 'ai_op'] as $f) {
                $undo['before'][$f] = $p['row'][$f];
            }
            $DB->update(self::T, $ai, ['id' => $id]);
        }
        Logger::decision('mapping_ai_opinion', 'mapping', $id, [
            'software' => $p['sample_name'], 'cpe' => $p['key']['vendor'] . ':' . $p['key']['product'],
            'verdict' => $p['verdict'], 'reason' => $p['reason'], 'client' => $client, 'new' => $p['row'] === null,
        ]);
        $row = $DB->request(['FROM' => self::T, 'WHERE' => ['id' => $id]])->current();
        return ['row' => self::row($row), 'undo' => $undo];
    }

    /** Vérifie qu'un avis peut être annulé (aucune décision humaine depuis). */
    public static function assertRestorable(array $undo): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $row = $DB->request(['FROM' => self::T, 'WHERE' => ['id' => (int) ($undo['id'] ?? 0)]])->current();
        if (!$row) {
            throw new \RuntimeException('Association introuvable : déjà supprimée.');
        }
        if (in_array($row['status'], ['validated', 'rejected'], true)) {
            throw new \RuntimeException('Une personne a décidé sur cette association depuis : l\'avis de l\'assistant est conservé avec sa décision.');
        }
        if ((string) ($undo['op'] ?? '') === '' || !hash_equals((string) $row['ai_op'], (string) $undo['op'])) {
            throw new \RuntimeException('Un avis plus récent a été donné sur cette association depuis : annuler d\'abord ce dernier avis.');
        }
        return $row;
    }

    public static function restore(array $undo): string
    {
        /** @var \DBmysql $DB */
        global $DB;
        $row = self::assertRestorable($undo);
        if (!empty($undo['inserted'])) {
            $DB->delete(self::T, ['id' => (int) $row['id'], 'status' => 'proposed']);
            // Les résultats « À vérifier » issus de cette association disparaissent à la prochaine analyse
            Logger::decision('mapping_ai_opinion_undo', 'mapping', (int) $row['id'], ['software' => $row['sample_name'], 'cpe' => $row['vendor'] . ':' . $row['product'], 'removed' => true]);
            return 'association proposée retirée';
        }
        $before = (array) ($undo['before'] ?? []);
        $DB->update(self::T, [
            'ai_verdict' => (string) ($before['ai_verdict'] ?? ''), 'ai_reason' => (string) ($before['ai_reason'] ?? ''),
            'ai_users_id' => (int) ($before['ai_users_id'] ?? 0), 'ai_client' => (string) ($before['ai_client'] ?? ''),
            'ai_date' => $before['ai_date'] ?? null, 'ai_op' => (string) ($before['ai_op'] ?? ''),
        ], ['id' => (int) $row['id']]);
        Logger::decision('mapping_ai_opinion_undo', 'mapping', (int) $row['id'], ['software' => $row['sample_name'], 'cpe' => $row['vendor'] . ':' . $row['product']]);
        return "avis précédent de l'assistant remis";
    }

    /**
     * Associations validées par une personne, au format de data/dictionary.json, pour enrichir le dictionnaire livré.
     * Les noms déjà reconnus par le dictionnaire actuel sont écartés (onlyNew).
     * @return array<string,mixed>
     */
    public static function dictionaryEntries(bool $onlyNew = true): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $byCpe = [];
        foreach ($DB->request(['FROM' => self::T, 'WHERE' => ['status' => 'validated'], 'ORDER' => ['vendor', 'product', 'name_norm']]) as $m) {
            if ($onlyNew) {
                $d = Dictionary::match((string) $m['name_norm'], (string) $m['manufacturer_norm']);
                if ($d !== null && $d['vendor'] === $m['vendor'] && $d['product'] === $m['product'] && $d['status'] === 'auto') {
                    continue;
                }
            }
            $cpe = $m['vendor'] . ':' . $m['product'];
            $byCpe[$cpe] ??= ['cpe' => $cpe, 'names' => [], 'publishers' => [], 'examples' => []];
            $byCpe[$cpe]['names'][$m['name_norm']] = $m['name_norm'];
            if ($m['manufacturer_norm'] !== '') {
                $byCpe[$cpe]['publishers'][$m['manufacturer_norm']] = $m['manufacturer_norm'];
            }
            if ($m['sample_name'] !== '' && count($byCpe[$cpe]['examples']) < 3) {
                $byCpe[$cpe]['examples'][$m['sample_name']] = $m['sample_name'];
            }
        }
        $products = array_values(array_map(static fn($p) => [
            'cpe' => $p['cpe'], 'names' => array_values($p['names']), 'publishers' => array_values($p['publishers']), 'examples' => array_values($p['examples']),
        ], $byCpe));
        return [
            'format' => 'vulnwatch-dictionary',
            'base' => Dictionary::version(),
            'description' => 'Associations validées sur cette instance, à relire puis fusionner dans data/dictionary.json (produits).',
            'count' => count($products),
            'products' => $products,
        ];
    }
}
