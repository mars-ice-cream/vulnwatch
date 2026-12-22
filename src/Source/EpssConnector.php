<?php

namespace GlpiPlugin\Vulnwatch\Source;

use GlpiPlugin\Vulnwatch\Config;
use GlpiPlugin\Vulnwatch\Cve;
use GlpiPlugin\Vulnwatch\Http\SafeHttpClient;
use GlpiPlugin\Vulnwatch\Logger;

/**
 * EPSS (FIRST) : probabilité qu'une CVE soit exploitée dans les 30 jours.
 * Interrogé par lots de 100 identifiants CVE, au plus une fois par jour et par CVE.
 */
final class EpssConnector implements SourceConnectorInterface
{
    public const BATCH = 100;

    public function __construct(private ?SafeHttpClient $client = null)
    {
    }

    public function getKey(): string
    {
        return 'epss';
    }

    public function getLabel(): string
    {
        return __('EPSS (FIRST) – probabilité d\'exploitation', 'vulnwatch');
    }

    public function isEnabled(): bool
    {
        return Config::getBool('epss_enabled');
    }

    public function describeOutboundData(): string
    {
        return sprintf(__('GET %s?cve=CVE-…,CVE-… (identifiants CVE uniquement, 100 par requête, une fois par jour).', 'vulnwatch'), Config::get('epss_url'));
    }

    /** @param int $budget nombre de requêtes (lots de 100 CVE) */
    public function run(int $budget): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        if (!$this->isEnabled()) {
            return ['ok' => true, 'done' => 0, 'errors' => 0, 'message' => 'désactivé'];
        }
        $ids = [];
        foreach ($DB->request(['SELECT' => ['id', 'cve_id'], 'FROM' => Cve::TABLE,
            'WHERE' => ['OR' => [['epss_fetched_at' => null], ['epss_fetched_at' => ['<', date('Y-m-d H:i:s', time() - 20 * 3600)]]]],
            'ORDER' => ['epss_fetched_at ASC'], 'LIMIT' => max(1, $budget) * self::BATCH]) as $r) {
            $ids[$r['cve_id']] = (int) $r['id'];
        }
        if ($ids === []) {
            return ['ok' => true, 'done' => 0, 'errors' => 0, 'message' => 'à jour'];
        }
        $client = $this->client ?? new SafeHttpClient();
        $done = $errors = 0;
        foreach (array_chunk(array_keys($ids), self::BATCH) as $chunk) {
            try {
                $resp = $client->get(Config::get('epss_url') . '?cve=' . implode(',', $chunk), ['Accept' => 'application/json']);
                if ($resp['status'] !== 200) {
                    throw new \RuntimeException('HTTP ' . $resp['status']);
                }
                $data = json_decode($resp['body'], true, 32, JSON_THROW_ON_ERROR);
                $found = self::import($data);
                $now = date('Y-m-d H:i:s');
                // CVE sans score EPSS (trop récentes) : on note quand même la tentative du jour
                $missing = array_diff($chunk, $found);
                if ($missing !== []) {
                    $DB->update(Cve::TABLE, ['epss_fetched_at' => $now], ['cve_id' => array_values($missing)]);
                }
                $done += count($chunk);
            } catch (\Throwable $e) {
                $errors++;
                Config::set(['epss_last_error' => date('Y-m-d H:i') . ' ' . mb_substr($e->getMessage(), 0, 300)]);
                Logger::log('EPSS : ' . $e->getMessage());
            }
        }
        if ($errors === 0) {
            Config::set(['epss_last_error' => '']);
        }
        return ['ok' => $errors === 0, 'done' => $done, 'errors' => $errors, 'message' => "$done CVE mises à jour, $errors erreur(s)"];
    }

    /** @return list<string> CVE trouvées dans la réponse */
    public static function import(array $data): array
    {
        /** @var \DBmysql $DB */
        global $DB;
        $found = [];
        $now = date('Y-m-d H:i:s');
        foreach ($data['data'] ?? [] as $row) {
            $id = strtoupper((string) ($row['cve'] ?? ''));
            if (!Cve::isValidId($id) || !is_numeric($row['epss'] ?? null)) {
                continue;
            }
            $DB->update(Cve::TABLE, [
                'epss_score'      => round((float) $row['epss'], 5),
                'epss_percentile' => is_numeric($row['percentile'] ?? null) ? round((float) $row['percentile'], 5) : null,
                'epss_date'       => preg_match('/^\d{4}-\d{2}-\d{2}$/', (string) ($row['date'] ?? '')) ? $row['date'] : null,
                'epss_fetched_at' => $now,
            ], ['cve_id' => $id]);
            $found[] = $id;
        }
        return $found;
    }
}
