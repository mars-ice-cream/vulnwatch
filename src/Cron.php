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
        // Analyse : une fois par jour, la nuit (22 h – 6 h), hors des heures de travail et des remontées d'inventaire
        CronTask::register(self::class, 'vulnwatchAnalyze', DAY_TIMESTAMP, ['state' => CronTask::STATE_WAITING, 'mode' => CronTask::MODE_EXTERNAL,
            'hourmin' => 22, 'hourmax' => 6, 'comment' => 'VulnWatch : rapprochement inventaire et suivi des corrections']);
        // Mise à jour depuis 1.4 ou avant : l'ancien réglage par défaut (toutes les heures, toute la journée) passe
        // à la nuit ; un réglage modifié par l'administrateur est laissé tel quel.
        /** @var \DBmysql $DB */
        global $DB;
        $DB->update('glpi_crontasks', ['frequency' => DAY_TIMESTAMP, 'hourmin' => 22, 'hourmax' => 6],
            ['itemtype' => self::class, 'name' => 'vulnwatchAnalyze', 'frequency' => HOUR_TIMESTAMP, 'hourmin' => 0, 'hourmax' => 24]);
        // Entretien de la base : une fois par semaine, la nuit (1 h – 5 h)
        CronTask::register(self::class, 'vulnwatchMaintenance', WEEK_TIMESTAMP, ['state' => CronTask::STATE_WAITING, 'mode' => CronTask::MODE_EXTERNAL,
            'hourmin' => 1, 'hourmax' => 5, 'comment' => 'VulnWatch : entretien de la base (résultats inutiles, historique, place disque)']);
        CronTask::register(self::class, 'vulnwatchVerify', 2 * MINUTE_TIMESTAMP, ['state' => CronTask::STATE_WAITING, 'mode' => CronTask::MODE_EXTERNAL,
            'comment' => 'VulnWatch : vérification des tickets de campagne passés en « Résolu » (inventaire forcé)']);
    }

    /**
     * Demande d'exécution manuelle (boutons « maintenant » de la configuration). Jamais dans la requête web :
     * sur un gros parc, l'analyse dépasse les limites d'une page (30 s, 128 Mo par défaut). La demande est
     * prise par l'action vulnwatchVerify (toutes les 2 minutes, à toute heure), y compris en dehors de la
     * plage horaire de nuit de l'analyse. @return int|null état de vulnwatchVerify (CronTask::STATE_*), null si introuvable
     */
    public static function requestRun(string $what): ?int
    {
        Config::set(['run_request_' . (in_array($what, ['collect', 'maintenance'], true) ? $what : 'analyze') => date('Y-m-d H:i:s')]);
        $task = new CronTask();
        if (!$task->getFromDBbyName(self::class, 'vulnwatchVerify')) {
            return null;
        }
        return (int) $task->fields['state'];
    }

    /** Exécute les demandes manuelles en attente (appelé par vulnwatchVerify). */
    private static function runRequested(): bool
    {
        $done = false;
        foreach (['collect' => 'cronVulnwatchCollect', 'analyze' => 'cronVulnwatchAnalyze', 'maintenance' => 'cronVulnwatchMaintenance'] as $what => $fn) {
            if (Config::get('run_request_' . $what) === '') {
                continue;
            }
            Config::set(['run_request_' . $what => '']); // effacée avant : une erreur ne relance pas en boucle
            Logger::log('Demande manuelle : ' . $what);
            self::$fn(null); // réglages par défaut (le paramètre de vulnwatchVerify ne s'applique pas)
            $done = true;
        }
        return $done;
    }

    public static function cronInfo(string $name): array
    {
        return match ($name) {
            'vulnwatchCollect' => ['description' => __('Collecte des sources de vulnérabilités', 'vulnwatch'), 'parameter' => __('Budget par connecteur', 'vulnwatch')],
            'vulnwatchAnalyze' => ['description' => __('Rapprochement inventaire / vulnérabilités', 'vulnwatch')],
            'vulnwatchVerify' => ['description' => __('Vérification des campagnes résolues (inventaire forcé)', 'vulnwatch')],
            'vulnwatchMaintenance' => ['description' => __('Entretien de la base (résultats inutiles, historique ancien, place disque)', 'vulnwatch')],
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

    /** Budget donné explicitement (ligne de commande --budget) : prime sur le lot NVD de la configuration. */
    public static ?int $explicitBudget = null;

    public static function cronVulnwatchCollect(?CronTask $task = null, ?int $budget = null): int
    {
        $budget ??= $task ? max(1, (int) $task->fields['param']) : 20;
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

    public static function cronVulnwatchMaintenance(?CronTask $task = null): int
    {
        $stats = Maintenance::run(1800);
        $task?->log(json_encode($stats));
        $task?->addVolume((int) $stats['purged_findings'] + (int) $stats['history']);
        return 1;
    }

    public static function cronVulnwatchVerify(?CronTask $task = null): int
    {
        $manual = self::runRequested();
        $r = Verification::process();
        if ($r['requested'] + $r['concluded'] + $r['cancelled'] === 0) {
            return $manual ? 1 : 0;
        }
        $task?->log(json_encode($r));
        $task?->addVolume($r['concluded']);
        return 1;
    }
}
