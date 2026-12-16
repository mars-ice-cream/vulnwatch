<?php

namespace GlpiPlugin\Vulnwatch\Compat;

/**
 * Base des objets persistés soumis au droit « plugin_vulnwatch » (alertes, acceptations de risque).
 * GLPI 12 : $rightname typé string, comme dans la classe mère (PHP exige une déclaration identique).
 */
abstract class PluginRightDbtm extends \CommonDBTM
{
    public static string $rightname = 'plugin_vulnwatch';
}
