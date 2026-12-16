<?php

namespace GlpiPlugin\Vulnwatch\Compat;

/**
 * Base des objets persistés soumis au droit « plugin_vulnwatch » (alertes, acceptations de risque).
 * GLPI 11 : $rightname non typé, comme dans la classe mère.
 */
abstract class PluginRightDbtm extends \CommonDBTM
{
    public static $rightname = 'plugin_vulnwatch';
}
