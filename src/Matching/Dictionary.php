<?php

namespace GlpiPlugin\Vulnwatch\Matching;

/**
 * Dictionnaire d'associations livré avec le plugin (data/dictionary.json) :
 *  - products : nom inventorié (normalisé) → produit CPE vérifié dans la NVD ;
 *  - known_without_data : logiciels reconnus mais sans données publiques exploitables
 *    (pilotes, runtimes, logiciels de gestion français…), comptés à part dans la couverture.
 */
final class Dictionary
{
    /** @var array{version:string, products:list<array<string,mixed>>, known:list<array{pattern:string, reason:string}>}|null */
    private static ?array $data = null;

    public static function file(): string
    {
        return dirname(__DIR__, 2) . '/data/dictionary.json';
    }

    /** @return array{version:string, products:list<array<string,mixed>>, known:list<array{pattern:string, reason:string}>} */
    private static function data(): array
    {
        if (self::$data !== null) {
            return self::$data;
        }
        $raw = is_file(self::file()) ? json_decode((string) file_get_contents(self::file()), true) : null;
        $products = [];
        foreach (($raw['products'] ?? []) as $p) {
            if (!is_string($p['cpe'] ?? null) || !str_contains($p['cpe'], ':')) {
                continue;
            }
            [$vendor, $product] = explode(':', $p['cpe'], 2);
            $products[] = [
                'vendor' => $vendor, 'product' => $product,
                'names' => array_map('strval', $p['names'] ?? []),
                'patterns' => array_map(static fn($r) => '/' . str_replace('/', '\/', (string) $r) . '/u', $p['patterns'] ?? []),
                'publishers' => array_map(static fn($x) => Normalizer::manufacturer((string) $x), $p['publishers'] ?? []),
            ];
        }
        $known = [];
        foreach (($raw['known_without_data'] ?? []) as $k) {
            if (is_string($k['pattern'] ?? null)) {
                $known[] = ['pattern' => '/' . str_replace('/', '\/', $k['pattern']) . '/u', 'reason' => (string) ($k['reason'] ?? '')];
            }
        }
        return self::$data = ['version' => (string) ($raw['version'] ?? '?'), 'products' => $products, 'known' => $known];
    }

    public static function version(): string
    {
        return self::data()['version'];
    }

    public static function count(): int
    {
        return count(self::data()['products']);
    }

    /**
     * @return array{vendor:string, product:string, status:string, confidence:int, reason:string}|null
     */
    public static function match(string $nameNorm, string $manufNorm): ?array
    {
        if ($nameNorm === '') {
            return null;
        }
        $variants = array_values(array_unique([$nameNorm, str_replace('-', ' ', $nameNorm)]));
        foreach (self::data()['products'] as $p) {
            $hit = false;
            foreach ($variants as $n) {
                if (in_array($n, $p['names'], true)) {
                    $hit = true;
                    break;
                }
                foreach ($p['patterns'] as $rx) {
                    if (@preg_match($rx, $n) === 1) {
                        $hit = true;
                        break 2;
                    }
                }
            }
            if (!$hit) {
                continue;
            }
            if ($p['publishers'] !== [] && $manufNorm !== '' && !self::publisherMatches($manufNorm, $p['publishers'])) {
                return ['vendor' => $p['vendor'], 'product' => $p['product'], 'status' => 'proposed', 'confidence' => 55,
                    'reason' => sprintf('Dictionnaire du plugin : nom reconnu, mais éditeur inventorié « %s » inattendu', $manufNorm)];
            }
            return ['vendor' => $p['vendor'], 'product' => $p['product'], 'status' => 'auto', 'confidence' => 95,
                'reason' => 'Dictionnaire vérifié du plugin (' . self::version() . ')'];
        }
        return null;
    }

    /** Le produit CPE figure-t-il dans le dictionnaire livré avec le plugin ? */
    /** Produits CPE du dictionnaire livré (catalogue figé, indépendant du parc). @return list<string> « éditeur:produit » */
    public static function cpes(): array
    {
        return array_values(array_unique(array_map(static fn($p) => strtolower($p['vendor'] . ':' . $p['product']), self::data()['products'])));
    }

    public static function hasCpe(string $vendor, string $product): bool
    {
        foreach (self::data()['products'] as $p) {
            if ($p['vendor'] === $vendor && $p['product'] === $product) {
                return true;
            }
        }
        return false;
    }

    /** Raison pour laquelle un logiciel reconnu n'a pas de données publiques, ou null. */
    public static function knownWithoutData(string $nameNorm): ?string
    {
        foreach (self::data()['known'] as $k) {
            if (@preg_match($k['pattern'], $nameNorm) === 1) {
                return $k['reason'];
            }
        }
        return null;
    }

    /** @param list<string> $publishers */
    private static function publisherMatches(string $manufNorm, array $publishers): bool
    {
        $hay = ' ' . $manufNorm . ' ';
        foreach ($publishers as $pub) {
            if ($pub !== '' && str_contains($hay, ' ' . $pub . ' ') || ($pub !== '' && str_starts_with($manufNorm, $pub))) {
                return true;
            }
        }
        return false;
    }
}
