<?php

namespace GlpiPlugin\Vulnwatch\Source;

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Eol;
use GlpiPlugin\Vulnwatch\Http\SafeHttpClient;
use GlpiPlugin\Vulnwatch\Logger;

/**
 * endoflife.date : cycles de vie d'une liste FIGÉE de produits (Eol::slugs()), rafraîchis chaque semaine.
 * Les requêtes sont les mêmes pour tous les parcs : rien ne révèle ce qui est installé.
 */
final class EolConnector implements SourceConnectorInterface
{
    public function __construct(private ?SafeHttpClient $client = null)
    {
    }

    public function getKey(): string
    {
        return 'eol';
    }

    public function getLabel(): string
    {
        return __('endoflife.date – fins de vie', 'vulnwatch');
    }

    public function isEnabled(): bool
    {
        return Config::getBool('eol_enabled');
    }

    public function describeOutboundData(): string
    {
        return sprintf(__('GET %s/{produit} pour une liste figée de %d produits (la même pour tous, présents ou non dans le parc), une fois par semaine.', 'vulnwatch'), Config::get('eol_url'), count(Eol::slugs()));
    }

    public function run(int $budget): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $state = [];
        foreach ($DB->request(['FROM' => Eol::PRODUCTS]) as $p) {
            $state[$p['slug']] = $p;
        }
        $client = $this->client ?? new SafeHttpClient();
        $done = $errors = $requests = 0;
        foreach (Eol::slugs() as $slug) {
            $s = $state[$slug] ?? null;
            $age = $s && $s['date_fetch'] ? time() - strtotime($s['date_fetch']) : PHP_INT_MAX;
            if ($s !== null && (($s['status'] === 'ok' && $age < 7 * 86400) || ($s['status'] !== 'ok' && $age < 86400))) {
                continue;
            }
            if ($requests >= max(1, $budget)) {
                break;
            }
            $requests++;
            $row = ['slug' => $slug, 'date_fetch' => date('Y-m-d H:i:s')];
            try {
                $resp = $client->get(rtrim(Config::get('eol_url'), '/') . '/' . rawurlencode($slug), ['Accept' => 'application/json']);
                if ($resp['status'] === 404) {
                    $row += ['status' => 'unknown', 'error' => 'produit inconnu d\'endoflife.date'];
                } elseif ($resp['status'] !== 200) {
                    throw new \RuntimeException('HTTP ' . $resp['status']);
                } else {
                    $p = Eol::parseProduct($resp['body']);
                    if ($p === null) {
                        throw new \RuntimeException('réponse inattendue');
                    }
                    $row += ['status' => 'ok', 'error' => null, 'label' => $p['label'], 'releases' => json_encode($p['releases'], JSON_UNESCAPED_UNICODE)];
                    $done++;
                }
            } catch (\Throwable $e) {
                $errors++;
                // Échec : les données précédentes sont conservées
                $row = ['slug' => $slug, 'date_fetch' => date('Y-m-d H:i:s'), 'status' => $s['status'] ?? 'error', 'error' => mb_substr($e->getMessage(), 0, 500)];
                Logger::log('endoflife.date ' . $slug . ' : ' . $e->getMessage());
            }
            if ($s === null) {
                $DB->insert(Eol::PRODUCTS, $row);
            } else {
                $DB->update(Eol::PRODUCTS, $row, ['slug' => $slug]);
            }
        }
        return ['ok' => $errors === 0, 'done' => $done, 'errors' => $errors, 'message' => sprintf('%d produit(s) mis à jour', $done)];
    }
}
