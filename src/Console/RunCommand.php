<?php

namespace GlpiPlugin\Vulnwatch\Console;

use Glpi\Console\AbstractCommand;
use GlpiPlugin\Vulnwatch\Cron;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/** php bin/console plugins:vulnwatch:run --step=collect|analyze|all|purge */
final class RunCommand extends AbstractCommand
{
    protected function configure()
    {
        parent::configure();
        $this->setName('plugins:vulnwatch:run');
        $this->setDescription('VulnWatch : exécute la collecte et/ou l\'analyse');
        $this->addOption('optimize', null, InputOption::VALUE_NONE, 'avec --step=purge : rend ensuite l\'espace disque libéré (OPTIMIZE TABLE, la table est bloquée en écriture pendant l\'opération)');
        $this->addOption('budget', 'b', InputOption::VALUE_REQUIRED, 'avec --step=collect|all : nombre de CVE à interroger par source pendant ce passage (par défaut : réglage « Lot NVD par exécution »)');
        $this->addOption('step', 's', InputOption::VALUE_REQUIRED, 'collect, analyze, all, maintenance (entretien complet de la base, comme l\'action automatique hebdomadaire) ou purge (résultats inutiles seulement)', 'all');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $step = (string) $input->getOption('step');
        if ($step === 'maintenance') {
            $output->writeln('Entretien de la base…');
            $stats = \GlpiPlugin\Vulnwatch\Maintenance::run(86400, static fn(string $m) => $output->writeln('  ' . $m));
            $output->writeln(json_encode($stats));
            return 0;
        }
        if ($step === 'purge') {
            $output->writeln('Nettoyage des résultats inutiles (non affectés, non évalués sans gravité, versions supprimées, sans rattachement)…');
            $n = \GlpiPlugin\Vulnwatch\Matching\Analyzer::purge(0, static function (int $total, int $last) use ($output): void {
                $output->writeln(sprintf('  %d supprimés (jusqu\'à l\'id %d)', $total, $last));
            });
            $output->writeln(sprintf('Terminé : %d résultats supprimés.', $n));
            // Un DELETE ne rend pas la place sur le disque (InnoDB) : seule une reconstruction de la table le fait
            if ($input->getOption('optimize')) {
                /** @var \DBmysql $DB */
                global $DB;
                foreach (['glpi_plugin_vulnwatch_findings', 'glpi_plugin_vulnwatch_findings_items'] as $t) {
                    $output->writeln("OPTIMIZE TABLE {$t}…");
                    $DB->doQuery('OPTIMIZE TABLE ' . $DB->quoteName($t));
                }
                $output->writeln('Espace disque rendu.');
            } else {
                $output->writeln('Pour rendre la place sur le disque : relancer avec --optimize (hors heures de travail).');
            }
            return 0;
        }
        if (in_array($step, ['collect', 'all'], true)) {
            $output->writeln('Collecte…');
            $explicit = $input->getOption('budget') !== null;
            $budget = $explicit ? max(1, (int) $input->getOption('budget')) : max(1, \GlpiPlugin\Vulnwatch\Config::getInt('nvd_batch_size'));
            Cron::$explicitBudget = $explicit ? $budget : null;
            $output->writeln(sprintf('Budget : %d CVE par source', $budget));
            Cron::cronVulnwatchCollect(null, $budget);
        }
        if (in_array($step, ['analyze', 'all'], true)) {
            $output->writeln('Analyse…');
            $since = date('Y-m-d H:i:s');
            $stats = (new \GlpiPlugin\Vulnwatch\Matching\Analyzer())->run();
            $stats['attestations_cleared'] = \GlpiPlugin\Vulnwatch\Verification::revalidateAttestations();
            $stats['campaign_followups'] = \GlpiPlugin\Vulnwatch\Campaign::notifyFixed($since);
            $stats['eol'] = \GlpiPlugin\Vulnwatch\Eol::analyze();
            $stats['alerts'] = \GlpiPlugin\Vulnwatch\Alert::detect();
            $stats['notified'] = \GlpiPlugin\Vulnwatch\Alert::notifyPending();
            $output->writeln(json_encode($stats));
        }
        return 0;
    }
}
