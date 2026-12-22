<?php

namespace GlpiPlugin\Vulnwatch;

use CronTask;
use GlpiPlugin\Vulnwatch\Matching\Analyzer;
use GlpiPlugin\Vulnwatch\Source\Cve5Connector;
use GlpiPlugin\Vulnwatch\Source\DistroConnector;
use GlpiPlugin\Vulnwatch\Source\EpssConnector;
use GlpiPlugin\Vulnwatch\Source\FeedConnector;
use GlpiPlugin\Vulnwatch\Source\KevConnector;
use GlpiPlugin\Vulnwatch\Source\MsrcConnector;
use GlpiPlugin\Vulnwatch\Source\NvdConnector;
use GlpiPlugin\Vulnwatch\Source\NvdProductConnector;
use GlpiPlugin\Vulnwatch\Source\EolConnector;
use GlpiPlugin\Vulnwatch\Source\SourceConnectorInterface;

/**
 * Actions automatiques natives GLPI, séparées par étape :
 *  - vulnwatchCollect : flux, NVD, KEV (chaque connecteur isolé : l'échec de l'un n'arrête pas les autres) ;
 *  - vulnwatchAnalyze : rapprochement local, suivi des corrections, alertes et notifications GLPI.
 * Les tickets ne sont jamais créés automatiquement : uniquement à la demande, depuis une alerte.
 */
final class Cron extends \CommonGLPI
{
    public static function registerTasks(): void
    {
        CronTask::register(self::class, 'vulnwatchCollect', HOUR_TIMESTAMP, ['param' => 20, 'state' => CronTask::STATE_WAITING, 'mode' => CronTask::MODE_EXTERNAL,
            'comment' => 'VulnWatch : collecte des sources (flux, NVD, CVE.org, distributions, Microsoft, KEV, EPSS)']);
        CronTask::register(self::class, 'vulnwatchAnalyze', HOUR_TIMESTAMP, ['state' => CronTask::STATE_WAITING, 'mode' => CronTask::MODE_EXTERNAL,
            'comment' => 'VulnWatch : rapprochement inventaire et suivi des corrections']);
        CronTask::register(self::class, 'vulnwatchVerify', 2 * MINUTE_TIMESTAMP, ['state' => CronTask::STATE_WAITING, 'mode' => CronTask::MODE_EXTERNAL,
            'comment' => 'VulnWatch : vérification des tickets de campagne passés en « Résolu » (inventaire forcé)']);
    }

    /**
     * Programme une action automatique « dès que possible » (prochain passage du cron de GLPI), au lieu de
     * l'exécuter dans la requête web : sur un gros parc, l'analyse dépasse les limites de temps et de
     * mémoire d'une page (30 s, 128 Mo par défaut). @return int|null état de la tâche (CronTask::STATE_*), null si introuvable
     */
    public static function requestRun(string $name): ?int
    {
        $task = new CronTask();
        if (!$task->getFromDBbyName(self::class, $name)) {
            return null;
        }
        $task->resetDate();
        return (int) $task->fields['state'];
    }

    public static function cronInfo(string $name): array
    {
        return match ($name) {
            'vulnwatchCollect' => ['description' => __('Collecte des sources de vulnérabilités', 'vulnwatch'), 'parameter' => __('Budget par connecteur', 'vulnwatch')],
            'vulnwatchAnalyze' => ['description' => __('Rapprochement inventaire / vulnérabilités', 'vulnwatch')],
            'vulnwatchVerify' => ['description' => __('Vérification des campagnes résolues (inventaire forcé)', 'vulnwatch')],
            default => [],
        };
    }

    /** @return list<SourceConnectorInterface> */
    public static function connectors(): array
    {
        // Ordre : les flux révèlent des CVE, la NVD puis CVE.org décrivent les produits touchés,
        // les distributions affinent les paquets Linux, Microsoft donne les correctifs de Windows, KEV et EPSS enrichissent la priorité.
        return [new FeedConnector(), new NvdConnector(), new NvdProductConnector(), new EolConnector(), new Cve5Connector(), new DistroConnector(), new MsrcConnector(), new KevConnector(), new EpssConnector()];
    }

    public static function cronVulnwatchCollect(?CronTask $task = null): int
    {
        $budget = $task ? max(1, (int) $task->fields['param']) : 20;
        $any = false;
        foreach (self::connectors() as $c) {
            try {
                $r = $c->run($budget);
            } catch (\Throwable $e) {
                $r = ['ok' => false, 'done' => 0, 'errors' => 1, 'message' => $e->getMessage()];
            }
            $msg = sprintf('%s : %s', $c->getLabel(), $r['message']);
            Logger::log($msg);
            $task?->log($msg);
            $task?->addVolume($r['done']);
            $any = $any || $r['done'] > 0;
        }
        return $any ? 1 : 0;
    }

    public static function cronVulnwatchAnalyze(?CronTask $task = null): int
    {
        $since = date('Y-m-d H:i:s');
        $stats = (new Analyzer())->run();
        $stats['attestations_cleared'] = Verification::revalidateAttestations();
        $stats['eol'] = Eol::analyze();
        $stats['campaign_followups'] = Campaign::notifyFixed($since);
        // Alertes (nouvelle P1, entrée KEV, régression, acceptation échue) : notifications GLPI, jamais de ticket
        $stats['alerts'] = Alert::detect();
        $stats['notified'] = Alert::notifyPending();
        $task?->log(json_encode($stats));
        $task?->addVolume($stats['evaluations']);
        return 1;
    }

    public static function cronVulnwatchVerify(?CronTask $task = null): int
    {
        $r = Verification::process();
        if ($r['requested'] + $r['concluded'] + $r['cancelled'] === 0) {
            return 0;
        }
        $task?->log(json_encode($r));
        $task?->addVolume($r['concluded']);
        return 1;
    }
}
