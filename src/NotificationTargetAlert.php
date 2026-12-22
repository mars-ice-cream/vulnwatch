<?php

namespace GlpiPlugin\Vulnwatch;

use NotificationTarget;

/**
 * Cible de notification des alertes VulnWatch (résolue par GLPI à partir du nom de la classe Alert).
 * Destinataires gérés par le cœur : administrateurs, profils, groupes, utilisateurs.
 */
class NotificationTargetAlert extends NotificationTarget
{
    public function getEvents()
    {
        return Alert::events();
    }

    public function addDataForTemplate($event, $options = [])
    {
        /** @var \DBmysql $DB */
        global $DB, $CFG_GLPI;
        $ids = array_map('intval', $options['alerts'] ?? [$this->obj->getID()]);
        $titles = [
            'new_p1'            => __('Nouvelle(s) vulnérabilité(s) P1', 'vulnwatch'),
            'kev_added'         => __('CVE du parc exploitée(s) activement (CISA KEV)', 'vulnwatch'),
            'regression'        => __('Régression(s) : version vulnérable réapparue', 'vulnwatch'),
            'exception_expired' => __('Acceptation(s) de risque échue(s)', 'vulnwatch'),
        ];
        $intro = [
            'new_p1'            => __('De nouvelles alertes de priorité P1 viennent d\'être établies sur des actifs de votre périmètre.', 'vulnwatch'),
            'kev_added'         => __('Des CVE présentes sur votre parc viennent d\'entrer au catalogue CISA des vulnérabilités exploitées.', 'vulnwatch'),
            'regression'        => __('Une version vulnérable a réapparu sur des actifs où la correction avait été constatée.', 'vulnwatch'),
            'exception_expired' => __('Des acceptations de risque sont arrivées à échéance : les alertes concernées redeviennent à traiter.', 'vulnwatch'),
        ];
        $entity = (int) ($options['entities_id'] ?? $this->obj->fields['entities_id'] ?? 0);
        $this->data['##vulnwatch.title##'] = $titles[$event] ?? $event;
        $this->data['##vulnwatch.intro##'] = $intro[$event] ?? '';
        $this->data['##vulnwatch.entity##'] = \Dropdown::getDropdownName('glpi_entities', $entity);
        // url_base contient déjà le chemin d'installation de GLPI (ne pas y ajouter root_doc)
        $front = rtrim((string) $CFG_GLPI['url_base'], '/') . '/plugins/vulnwatch/front/';
        $this->data['##vulnwatch.url##'] = $front . 'dashboard.php';
        $this->data['alerts'] = [];
        foreach ($DB->request(['SELECT' => ['a.*', 'c.cve_id'], 'FROM' => Alert::TABLE . ' AS a',
            'LEFT JOIN' => ['glpi_plugin_vulnwatch_cves AS c' => ['ON' => ['a' => 'plugin_vulnwatch_cves_id', 'c' => 'id']]],
            'WHERE' => ['a.id' => $ids], 'ORDER' => 'a.priority_score DESC']) as $a) {
            $asset = '';
            if ($a['itemtype'] && ($item = getItemForItemtype($a['itemtype'])) && $item->getFromDB((int) $a['items_id'])) {
                $asset = (string) $item->fields['name'];
            }
            $software = '';
            if ((int) $a['plugin_vulnwatch_findings_items_id'] > 0) {
                $f = $DB->request(['SELECT' => ['s.name', 'f.version_found', 'f.product_label'], 'FROM' => 'glpi_plugin_vulnwatch_findings_items AS i',
                    'INNER JOIN' => ['glpi_plugin_vulnwatch_findings AS f' => ['ON' => ['i' => 'plugin_vulnwatch_findings_id', 'f' => 'id']]],
                    'LEFT JOIN' => ['glpi_softwares AS s' => ['ON' => ['f' => 'softwares_id', 's' => 'id']]],
                    'WHERE' => ['i.id' => $a['plugin_vulnwatch_findings_items_id']]])->current();
                $software = $f ? trim(($f['name'] ?? $f['product_label']) . ' ' . $f['version_found']) : '';
            }
            $this->data['alerts'][] = [
                '##alert.cve##'      => (string) ($a['cve_id'] ?? ''),
                '##alert.cveurl##'   => $front . 'cve.php?id=' . (int) $a['plugin_vulnwatch_cves_id'],
                '##alert.asset##'    => $asset,
                '##alert.software##' => $software,
                '##alert.priority##' => $a['priority_score'] >= 80 ? 'P1' : ($a['priority_score'] >= 60 ? 'P2' : ($a['priority_score'] >= 40 ? 'P3' : ($a['priority_score'] > 0 ? 'P4' : '—'))),
                '##alert.summary##'  => (string) $a['summary'],
            ];
        }
        $this->data['##vulnwatch.count##'] = count($this->data['alerts']);
        $this->getTags();
        foreach ($this->tag_descriptions[\NotificationTarget::TAG_LANGUAGE] as $tag => $values) {
            $this->data[$tag] ??= $values['label'];
        }
    }

    public function getTags()
    {
        $tags = [
            'vulnwatch.title' => __('Titre de l\'alerte', 'vulnwatch'), 'vulnwatch.intro' => 'Introduction', 'vulnwatch.entity' => __('Entité', 'vulnwatch'),
            'vulnwatch.url' => __('Lien vers VulnWatch', 'vulnwatch'), 'vulnwatch.count' => __('Nombre d\'alertes', 'vulnwatch'),
            'alert.cve' => 'CVE', 'alert.cveurl' => __('Lien vers la CVE', 'vulnwatch'), 'alert.asset' => 'Actif', 'alert.software' => __('Logiciel et version', 'vulnwatch'),
            'alert.priority' => __('Priorité', 'vulnwatch'), 'alert.summary' => __('Détail', 'vulnwatch'),
        ];
        foreach ($tags as $tag => $label) {
            $this->addTagToList(['tag' => $tag, 'label' => $label, 'value' => true, 'events' => array_keys(Alert::EVENTS)]);
        }
        $this->addTagToList(['tag' => 'alerts', 'label' => __('Liste des alertes', 'vulnwatch'), 'value' => false, 'foreach' => true, 'events' => array_keys(Alert::EVENTS)]);
        asort($this->tag_descriptions);
    }
}
