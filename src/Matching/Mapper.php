<?php

namespace GlpiPlugin\Vulnwatch\Matching;

/**
 * Propose des associations « logiciel GLPI → produit CPE » à partir des produits
 * effectivement cités par les CVE de la base locale.
 *
 * Statuts :
 *  - auto      : dictionnaire vérifié (data/dictionary.json), ou nom ET éditeur concordants, sans autre candidat ;
 *  - proposed  : ressemblance (nom seul, inclusion, plusieurs candidats) → résultats « À vérifier » ;
 *  - validated / rejected : décision de l'administrateur, jamais écrasée par une analyse.
 */
final class Mapper
{
    /**
     * @param array<string, list<string>> $productsByToken  « firefox » → ["mozilla:firefox", …]
     * @return list<array{vendor:string,product:string,status:string,confidence:int,reason:string}>
     */
    public static function candidates(string $nameNorm, string $manufNorm, array $productsByToken, array $knownProducts, string $rawName = ''): array
    {
        if ($nameNorm === '') {
            return [];
        }
        $out = [];
        $add = static function (string $vendor, string $product, string $status, int $conf, string $reason) use (&$out): void {
            $k = $vendor . ':' . $product;
            if (!isset($out[$k]) || $out[$k]['confidence'] < $conf) {
                $out[$k] = ['vendor' => $vendor, 'product' => $product, 'status' => $status, 'confidence' => $conf, 'reason' => $reason];
            }
        };

        // Paquets Linux : « openssh-server » ⇔ « openssh server » (le tiret est conservé pour « 7-zip »)
        $dashless = str_replace('-', ' ', $nameNorm);
        // Dictionnaire livré avec le plugin (data/dictionary.json), produits CPE vérifiés dans la NVD
        if (($d = Dictionary::match($nameNorm, $manufNorm)) !== null) {
            $add($d['vendor'], $d['product'], $d['status'], $d['confidence'], $d['reason']);
        }

        $nameTokens = Normalizer::tokens($nameNorm);
        $manufTokens = Normalizer::tokens($manufNorm);
        $tryNames = array_values(array_unique([$nameNorm, $dashless]));
        // « mozilla firefox » (éditeur « mozilla » ou vide) → produit « firefox » ; l'éditeur est vérifié ensuite
        $stripped = null;
        if (count($nameTokens) > 1 && ($manufTokens === [] || $nameTokens[0] === $manufTokens[0])) {
            $stripped = implode(' ', array_slice($nameTokens, 1));
            $tryNames[] = $stripped;
        }

        foreach ($tryNames as $candidateName) {
            foreach ($productsByToken[$candidateName] ?? [] as $vp) {
                [$vendor, $product] = explode(':', $vp, 2);
                if (self::vendorMatches($vendor, $manufTokens, $nameTokens)) {
                    $add($vendor, $product, 'auto', 85, 'Nom et éditeur concordants avec le produit CPE');
                } elseif ($candidateName === $stripped && !in_array($stripped, [$nameNorm, $dashless], true)) {
                    // Nom amputé de l'éditeur (« fusioninventory agent » → « agent ») : seul le même éditeur compte,
                    // sinon tous les produits « agent » de la NVD seraient proposés
                    continue;
                } else {
                    $add($vendor, $product, 'proposed', 50, $manufNorm === ''
                        ? 'Nom identique au produit CPE, éditeur absent de l\'inventaire'
                        : 'Nom identique au produit CPE mais éditeur différent (« ' . $manufNorm . ' » / « ' . $vendor . ' »)');
                }
            }
        }

        // Inclusion : les jetons du produit, consécutifs et dans l'ordre, dans le nom ; éditeur concordant.
        // Pas pour un composant (pack de langue, pilote, SDK, module complémentaire…) : ce n'est pas le produit.
        $included = [];
        // le nom brut compte aussi : la normalisation retire « MUI », marque des packs de langue d'Office
        $rawTokens = preg_split('/[^a-z0-9+\-]+/', mb_strtolower($rawName)) ?: [];
        if (!self::looksLikeComponent(array_merge($nameTokens, $rawTokens))) {
            $dashTokens = Normalizer::tokens($dashless);
            foreach ($knownProducts as $vp => $productTokens) {
                [$vendor, $product] = explode(':', $vp, 2);
                if (isset($out[$vp]) || count($productTokens) === 0 || !(count($productTokens) >= 2 || strlen($productTokens[0]) >= 5)) {
                    continue;
                }
                $pos = self::findSequence($nameTokens, $productTokens);
                if ($pos === null) {
                    $pos = self::findSequence($dashTokens, $productTokens);
                }
                if ($pos === null || !self::vendorMatches($vendor, $manufTokens, $nameTokens)) {
                    continue;
                }
                // Produit d'un seul mot (« access », « project ») : en tête du nom, après l'éditeur ou après un autre
                // produit du même éditeur (« microsoft office excel »), jamais au milieu (« global secure access client »)
                if (count($productTokens) === 1 && $pos > 0) {
                    $vTokens = Normalizer::tokens(str_replace('-', ' ', Normalizer::cpeToken($vendor)));
                    $before = array_slice($nameTokens, 0, $pos);
                    $ok = array_diff($before, $vTokens, $manufTokens, self::vendorWords($vendor, $knownProducts)) === [];
                    if (!$ok) {
                        continue;
                    }
                }
                $included[$vp] = $productTokens;
            }
            // Garder le produit le plus précis : « sql server » plutôt que « server », « acrobat reader » plutôt que « acrobat »
            foreach ($included as $vp => $toks) {
                [$vendor] = explode(':', $vp, 2);
                foreach ($included as $vp2 => $toks2) {
                    if ($vp2 !== $vp && str_starts_with($vp2, $vendor . ':') && count($toks2) > count($toks) && array_diff($toks, $toks2) === []) {
                        continue 2;
                    }
                }
                [, $product] = explode(':', $vp, 2);
                $add($vendor, $product, 'proposed', 60, 'Produit CPE inclus dans le nom du logiciel, éditeur concordant');
            }
        }

        $list = array_values($out);
        // Plusieurs candidats automatiques non issus du dictionnaire : ambiguïté → proposés
        $autos = array_filter($list, static fn($c) => $c['status'] === 'auto');
        if (count($autos) > 1) {
            foreach ($list as &$c) {
                if ($c['status'] === 'auto' && $c['confidence'] < 95) {
                    $c['status'] = 'proposed';
                    $c['confidence'] = 55;
                    $c['reason'] .= ' — plusieurs produits possibles';
                }
            }
            unset($c);
        }
        return $list;
    }

    /** @param list<string> $manufTokens */
    /** Mots marquant un composant plutôt que le produit lui-même. */
    private const COMPONENT_WORDS = ['mui', 'language', 'langpack', 'localization', 'proofing', 'proof', 'korrekturhilfen', 'sdk', 'addin', 'add-in',
        'plug-in', 'plugin', 'interop', 'component', 'components', 'metadata', 'redistributable', 'driver', 'drivers', 'prerequisites',
        'bootstrapper', 'intellisense', 'documentation', 'help', 'samples', 'clr', 'writer', 'connector', 'odbc', 'oledb', 'font', 'fonts',
        'dictionaries', 'spelling', 'linguistique', 'idioma', 'sprachpaket', 'taalpakket'];

    /** @param list<string> $tokens */
    private static function looksLikeComponent(array $tokens): bool
    {
        if (array_intersect($tokens, self::COMPONENT_WORDS) !== []) {
            return true;
        }
        // Composants installés avec SQL Server : leur numéro n'est pas celui du moteur. « setup » est retiré
        // par la normalisation, d'où la lecture sur le nom brut (les jetons bruts sont passés ici aussi).
        $joined = ' ' . implode(' ', $tokens) . ' ';
        if (str_contains($joined, ' sql ') && str_contains($joined, ' server ')) {
            foreach (self::SQL_SERVER_COMPONENTS as $c) {
                if (str_contains($joined, ' ' . $c . ' ')) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Composants de SQL Server qui ne sont pas le moteur (pas LocalDB : c'est le moteur, il reçoit les mêmes correctifs). */
    private const SQL_SERVER_COMPONENTS = ['setup', 'setup support files', 'browser', 'rsfx', 'policies', 't-sql language service', 'language service',
        'vss writer', 'management objects', 'clr types', 'native client', 'shared management objects', 'data-tier', 'dac', 'dacfx', 'telemetry', 'ceip', 'batch parser', 'xel'];

    /** Position de $needle (suite de jetons consécutifs) dans $hay, ou null. @param list<string> $hay @param list<string> $needle */
    private static function findSequence(array $hay, array $needle): ?int
    {
        $n = count($needle);
        for ($i = 0, $max = count($hay) - $n; $i <= $max; $i++) {
            if (array_slice($hay, $i, $n) === $needle) {
                return $i;
            }
        }
        return null;
    }

    /** Mots des produits d'un seul mot d'un éditeur (« office », « excel »…), calculés une fois. @return list<string> */
    private static function vendorWords(string $vendor, array $knownProducts): array
    {
        static $cache = [];
        $key = $vendor . '|' . count($knownProducts);
        if (!isset($cache[$key])) {
            $cache[$key] = [];
            foreach ($knownProducts as $vp => $toks) {
                if (count($toks) === 1 && str_starts_with($vp, $vendor . ':')) {
                    $cache[$key][] = $toks[0];
                }
            }
        }
        return $cache[$key];
    }

    private static function vendorMatches(string $vendor, array $manufTokens, array $nameTokens): bool
    {
        $v = Normalizer::cpeToken($vendor);
        if ($v === '') {
            return false;
        }
        $vTokens = Normalizer::tokens(str_replace('-', ' ', $v));
        $hay = array_merge($manufTokens, Normalizer::tokens(str_replace('-', ' ', implode(' ', $manufTokens))));
        if ($manufTokens !== [] && count(array_diff($vTokens, $hay)) === 0) {
            return true;
        }
        // L'éditeur peut figurer en tête du nom (« Mozilla Firefox ») quand la colonne éditeur est vide
        return $manufTokens === [] && $nameTokens !== [] && $nameTokens[0] === $vTokens[0];
    }
}
