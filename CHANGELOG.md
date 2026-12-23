# Journal des versions

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Versions testées sur GLPI 11 et GLPI 12.

## [1.6.0] – 2026-12-22

### Modifié
- **Une ligne par poste et par version de logiciel** au lieu d'une ligne par CVE. Firefox 128.0 touché par 12 CVE sur un poste donne une seule ligne, portée par la CVE la plus grave (exploitée d'abord, puis CVSS, EPSS, la plus récente), avec « + 11 autres CVE » et la **version cible** : la plus haute version corrigée parmi toutes ces CVE (chaque CVE donne déjà la correction de la branche installée, une ESR reçoit sa version ESR). Quand une faille touche « jusqu'à X inclus » sans correctif connu au-delà, la cible devient « > X ». En dessous de cette version, il y a une mise à jour à faire ; au-dessus, toutes les CVE connues sont corrigées. Même principe pour Windows : une ligne par poste, avec la build cible.
- Les CVE restent connues une par une : la page d'une CVE liste tous les postes concernés, même quand elle n'est pas en tête de leur ligne, et la recherche par CVE les trouve aussi. Le tableau de bord et la vue par CVE regroupent les lignes par CVE de tête.
- L'acceptation de risque, la correction déclarée, la campagne et les alertes portent désormais sur la version du logiciel (toutes ses CVE à la fois).
- Régression : détectée quand une version de nouveau vulnérable reprend une CVE déjà corrigée sur le poste, ou le même logiciel, même si GLPI a recréé le logiciel sous un autre identifiant.
- Alerte « entrée au catalogue KEV » : envoyée aussi quand la CVE n'est pas en tête de la ligne.
- Export CSV : colonnes « Version cible », « Nombre de CVE » et « Autres CVE de la version ».

- **Seule la version la plus récente d'un logiciel est suivie sur un poste** (failles et fins de vie) : une ancienne installation restée dans l'inventaire à côté d'une plus récente (Firefox 128 oublié à côté de 133, ancien Java 8 Update 201 à côté de l'Update 401) ne donne plus d'alerte ; sa ligne est close avec la raison et le suivi passe sur la version récente. Les logiciels installés côte à côte par conception (Java, .NET Runtime, Desktop Runtime, .NET Host, ASP.NET Core, Python, PHP, Visual C++, Node.js, SQL Server, Visual Studio…) gardent la plus récente de chaque branche : .NET 8, 9 et 10 restent suivis ensemble. Réglage pour revenir à toutes les versions.
- **Indices par le nom (CISA KEV sans versions)** : marqués « Indice », plafonnés en priorité P4 et comptés à part sur le tableau de bord, pour ne plus noyer les vraies failles. Dans une ligne, une faille rapprochée par les versions passe toujours devant un indice. Nouveau réglage pour les masquer complètement.
- Les indices par le nom ne s'appliquent plus aux composants de Windows (Internet Explorer, DirectX, Lecteur Windows Media, .NET Framework intégré…), couverts par les bulletins Microsoft, ni aux paquets d'une distribution Linux identifiée, couverts par les avis de la distribution. (Rappel 1.5 : seulement pour une faille de moins de 2 ans déjà consultée sans résultat à la NVD et à CVE.org.)
- Ligne de commande : `--budget=N` fixe le nombre de CVE interrogées par source pour ce passage ; sans l'option, le réglage « Lot NVD par exécution » s'applique (au lieu de 20 en dur).

- **Conditions de système évaluées poste par poste** : une faille réservée à Windows (ou à Linux) sur une version installée sous plusieurs systèmes n'est plus « à vérifier » pour tout le monde. Un serveur Linux avec la même version de PHP ou de .NET ne fait plus passer les postes Windows en « à vérifier », et n'est pas signalé lui-même.
- **Exchange : build → mise à jour cumulative (CU)**. Les critères NVD « Exchange 2019 CU13 » sont comparés au build (15.2.1258.x = CU13) : CU plus récente → non concerné ; même CU → à vérifier (mise à jour de sécurité SU installée ?) ; CU plus ancienne → à vérifier (CU plus maintenue).
- **Composants de SQL Server** (Setup, Setup Support Files, Browser, RsFx Driver, Policies, T-SQL Language Service, VSS Writer, Management Objects, CLR Types, Native Client…) : plus rattachés au moteur SQL Server, leur numéro n'est pas celui du moteur. LocalDB reste rattaché : c'est le moteur.
- **« À vérifier » à confiance faible** (moins de 60 %) : priorité plafonnée en P3, pour ne plus passer devant une faille établie.
- **« Non évalué » hors des alertes actives** : version inconnue ou non comparable → priorité P4, plus comptés dans les alertes ouvertes ni les P1/P2 ; nombre affiché à part sur le tableau de bord.
- **Critère « toutes versions » sur un produit qui se met à jour seul** (Chrome, Edge, Firefox, Teams, Zoom, OneDrive…) : « non évalué » au lieu d'« à vérifier », sauf faille exploitée (CISA KEV).
- **Version « NN.0.0.0 »** (16.0.0.0) : numéro générique de l'installeur, jugé peu fiable ; jamais « établi », au plus « à vérifier » à 50 %.
- **Paquets Linux d'un même paquet source** (openssh-server, openssh-client… à la même version) : une seule ligne par poste, les avis de la distribution portant sur le paquet source.
- **Paquets de transition vers snap** (Ubuntu, version « 1snap1 ») : ignorés, le logiciel réel est un snap.
- **.NET Desktop Runtime de même version qu'un .NET Runtime** sur le poste : une seule ligne (mêmes correctifs).
- **Windows** : la version (24H2, 22H2…) est lue dans le build quand l'inventaire remonte l'ancien numéro « 2009 ».
- **Version précédée de lettres** (« ad 7.0.15 » d'AnyDesk) : non comparable, donc « non évalué » (elle était comparée à tort à « ≤ 3.6.0 »). Un « v » collé au numéro (v1.2.3) reste admis.
- **Versions factices d'Acrobat** (26.0.0.1, 23.0.0.0, 24.0.0.1) : « non évalué ». Aucune version publiée n'a cette forme (les vraies sont du type 25.001.20531).
- Dictionnaire 2026.12.4 : Teams Machine-Wide Installer et les ASP.NET Core Targeting Pack ne sont plus rattachés (installeur et fichiers de référence, pas le produit lui-même).
- Colonnes manquantes ajoutées d'elles-mêmes au chargement du plugin quand un paquet est réinstallé par-dessus un autre au même numéro de version (évite « Une erreur est survenue » sur la vue par CVE ou le tableau de bord).
### Mise à jour depuis 1.5
- Les lignes existantes sont fusionnées automatiquement à l'installation (une par poste et par version) : la ligne gardée est l'active, sinon celle qui porte une acceptation de risque, une campagne ou une déclaration ; acceptations et alertes sont rattachées à la ligne gardée. Si les lignes fusionnées appartenaient à des campagnes différentes, la ligne gardée reste membre de chacune (aucun ticket ne se croit corrigé à tort). Les colonnes de la nouvelle ligne (liste des CVE, version cible) sont remplies à la prochaine analyse.

## [1.5.0] – 2026-12-22

### Ajouté
- **Entretien automatique de la base** (action `vulnwatchMaintenance`, chaque semaine entre 1 h et 5 h) : résultats inutiles, historique clos des actifs au-delà de 13 mois (les acceptations de risque sont gardées), alertes envoyées au-delà de 6 mois quand la vulnérabilité n'est plus active, bulletins de veille traités au-delà de 12 mois, journal des décisions au-delà de 36 mois ; puis reconstruction des tables où au moins 50 Mo et 20 % sont libres (un DELETE seul ne réduit pas les fichiers de la base). Durées réglables dans la configuration, qui affiche aussi la taille de chaque table et la place récupérable. Bouton « Lancer l'entretien maintenant » et `php bin/console plugins:vulnwatch:run --step=maintenance`.
- **Fins de vie** (nouvelle page *Fins de vie*, source endoflife.date) : systèmes (Windows 10/11 par version et édition, LTSC compris, Windows Server) et logiciels (Firefox, Thunderbird, PHP, Python, Node.js, Java, .NET, PostgreSQL, MySQL, MariaDB, Tomcat, Apache, nginx, OpenSSL, LibreOffice, VirtualBox, Git, Veeam, VMware Workstation, TeamViewer, PowerShell) qui ne reçoivent plus de correctifs de sécurité, ou plus dans les 6 mois. Affiché par branche avec la dernière version de la branche et la liste des actifs, rappelé sur le tableau de bord et dans l'onglet de chaque actif. Liste de produits figée, la même pour tous : rien ne sort du parc. Pas d'alerte ni de ticket automatique.
- **Filet de sécurité KEV par le nom** : seulement pour une faille de moins de 2 ans que la NVD ou CVE.org ont déjà consultée sans y trouver de versions (une vieille faille comme CVE-2010-0249, qui visait Internet Explorer 6 à 8, ne remonte plus sur Internet Explorer 11). Une faille du catalogue CISA KEV (donc activement exploitée) sans plage de versions publiée par la NVD ou CVE.org est rapprochée par le nom du produit et de l'éditeur. Toujours *À vérifier* (confiance 30), jamais établie, et seulement pour les logiciels qui n'ont pas déjà un résultat sur cette CVE.
- **Version anglaise** : toute l'interface (pages, onglets, tableaux, configuration, notifications, export CSV) suit la langue de l'utilisateur GLPI. Les variantes du français (France, Canada, Belgique) restent en français. Les explications détaillées enregistrées à l'analyse (« Version 128.0 dans la plage affectée »…) restent en français pour l'instant.

### Corrigé
- **Analyse sur un gros parc** : l'analyse gardait en mémoire tous les résultats d'un logiciel d'un coup (toutes ses versions × toutes les CVE du produit). Avec « toutes les CVE des produits suivis », elle pouvait dépasser 1 Go. Elle traite maintenant une version à la fois : mesuré sur 2 500 postes avec 4 500 critères Firefox, plus de 1 Go avant, environ 300 Mo après.
- **Durée de l'analyse** : un résultat ou un rattachement qui n'a pas changé n'est plus réécrit (avant, chaque passage remettait au moins une date à jour, ligne par ligne), les rattachements d'un résultat sont lus en une requête, et les écritures restantes sont regroupées en transactions. Mesuré sur 2 500 postes, 40 000 résultats et 680 000 rattachements : une analyse sans changement passe de 291 s à 21 s, et de 486 Mo à 331 Mo.
- **Boutons « Lancer l'analyse / la collecte maintenant »** : ils ne lancent plus le travail dans la page (limites de 30 s et 128 Mo, d'où l'erreur « Allowed memory size exhausted »). La demande est prise dans les 2 minutes par l'action automatique `vulnwatchVerify`, à toute heure. Résultat dans `vulnwatch.log`.
- **Analyse une fois par jour, la nuit** (22 h – 6 h) au lieu de toutes les heures. Une installation qui avait gardé l'ancien réglage par défaut passe à la nuit ; un réglage modifié est conservé. La collecte reste toutes les heures.
- **CVE rejetées** (NVD « Rejected », CVE.org « REJECTED », avis OSV retirés) : plus aucune alerte, et les alertes existantes sont closes.
- **Paquets Linux rattachés par le nom** : `linux-base` ou `linux-firmware` ne sont plus pris pour le noyau, ni un module Perl (`libyaml-tiny-perl`) pour la bibliothèque C (`libyaml`). Un rattachement par le début du nom n'est fait que si l'avis ne liste pas ses paquets binaires, et reste « À vérifier » (50 % au plus), jamais établi.
- **CVE anciennes sans version** : une CVE de plus de 2 ans, hors KEV, dont la source ne précise aucune version (ex. CVE-2000-0160 sur Outlook) ne produit plus d'alerte. Une CVE récente dans ce cas reste « À vérifier ».
- Fins de vie : Windows 10 LTSC Entreprise n'est plus confondu avec LTSC IoT ; Windows Server 2012 R2 est reconnu.
- **Faux « non affecté » sur les produits versionnés par année** : la NVD désigne Exchange, SQL Server, Office, SharePoint, Visual Studio ou LabVIEW par leur année (« 2016 », « 2008_r2 »), l'inventaire par leur build (15.1.x, 13.0.x…). Comparer 15.1 à 2016 classait à tort ces serveurs « non affectés ». L'édition est lue dans le nom du logiciel (« SQL Server 2019 … ») ou dans la numérotation connue de l'éditeur (Exchange 15.1 = 2016, SQL Server 13 = 2016…) ; à défaut, « non évalué », jamais « non affecté ». L'effet inverse (« ≤ 2012 » face à un build 21.0 → faux positif) disparaît aussi.
- **Associations devinées à tort** : un nom amputé de l'éditeur (« FusionInventory Agent » → « agent ») n'est plus rapproché des produits d'autres éditeurs ; l'inclusion exige les mots du produit consécutifs (« SQL Server … SharePoint SharedService » n'est plus SharePoint Server), un produit d'un seul mot doit être en tête du nom (« Global Secure Access Client » n'est plus Microsoft Access), le produit le plus précis l'emporte, et les composants (packs de langue MUI, pilotes, SDK, modules complémentaires, connecteurs…) ne sont plus proposés.
- **Associations périmées** : une association automatique ou proposée que l'analyse ne propose plus (logiciel renommé, dictionnaire corrigé) ne produit plus de résultats « à vérifier » ; ses rattachements sont clos avec ce motif. Les décisions humaines et les propositions de l'assistant IA ne sont pas concernées.
- **Table des résultats démesurée** (4,6 millions de lignes sur un parc d'essai, presque toutes « non affecté ») : un résultat jamais signalé et non affecté n'est plus enregistré, les résultats existants d'une version sont lus en une requête (au lieu d'une par CVE × version), et seuls les résultats à suivre sont gardés en mémoire pour la clôture. 
- **Notification « CVE du parc entrée au catalogue KEV »** : envoyée seulement quand la vulnérabilité est établie sur l'actif, plus pour un « à vérifier » (sinon un rapprochement incertain pouvait notifier des milliers d'actifs).
- **Clôture des résultats non revus** : mises à jour groupées par lots de 1 000 dans des transactions, lecture par pages (avant : une validation par ligne, environ 43 000 lignes par minute).
- **Nettoyage** : sont supprimés, s'ils ne sont rattachés à aucun poste, les résultats « non affecté », les résultats d'une version de logiciel supprimée de GLPI, et les « non évalué » dus à l'écriture des versions par la source (années d'Office, de SQL Server…) hors CVE exploitées ou critiques. Ces derniers ne sont d'ailleurs plus créés. Chaque analyse nettoie pendant 10 minutes au plus, avant le rattachement aux postes ; `php bin/console plugins:vulnwatch:run --step=purge` nettoie tout d'un coup.
- **Systèmes cités par la NVD** : une CVE qui ne vaut que pour macOS et Linux (« avec l'un de : apple:macos | linux:linux_kernel ») est « non affectée » sur un poste Windows ; une condition « Windows » sur un poste Windows est vérifiée au lieu de rester « non vérifiable ». Les plateformes mobiles (Outlook pour Android, iPhone, iPad) ne sont plus comparées aux versions Windows. Les conditions sur un autre logiciel (Visual Studio…) restent « à vérifier ».
- **Versions des runtimes .NET** : l'inventaire remonte la version du paquet d'installation (64.136.61665 pour .NET 8.0.34, 80.64.63230 pour 10.0.16) ; la version écrite dans le nom est utilisée. Les comparaisons de CVE et la fin de vie (.NET 6, .NET 8) deviennent justes.
- **Fiche de l'actif** : une CVE qui touche plusieurs logiciels ou versions (runtime 8 et 10, doublon d'inventaire 10.0.14 / 10.0.14.50000) est regroupée sous une seule cellule ; le titre compte les CVE.
- **Avis de l'assistant IA** : les produits CPE contenant « / » (ex. `intel:proset/wireless_wifi`) sont acceptés, comme à l'import.

### Modifié
- **Associations seulement « proposées »** : elles ne produisent plus d'alerte tant qu'une personne ne les a pas validées (avant : des « à vérifier » à 50-60 %). Les associations automatiques sûres (dictionnaire, nom et éditeur identiques) et les validées alertent comme avant. L'ancien comportement reste disponible dans la configuration.
- **Actifs exclus de l'analyse** : par statut GLPI (archivé, rebut, stock, conteneur…) et/ou sans inventaire par agent depuis N jours (désactivé par défaut). Leurs alertes passent « hors périmètre » et reviennent si l'actif redevient actif ; la configuration liste les actifs exclus. Une version installée seulement sur des postes écartés n'est plus évaluée (c'était une source de résultats « actifs » sans aucun poste).
- **Toutes les CVE des produits suivis** : par défaut, la NVD n'est plus interrogée qu'avec les **97 produits du dictionnaire du plugin** (liste figée, la même pour tous, présents ou non dans le parc) : rien ne révèle le contenu du parc. L'ancien comportement (produits reconnus dans le parc, plus complet mais la NVD reçoit la liste) reste disponible dans la configuration, *Produits interrogés*. Les installations qui utilisaient l'option passent au dictionnaire sauf choix contraire.
- Produits CPE contenant `&` (Veeam Backup & Replication, Intel Driver & Support Assistant) correctement échappés dans les requêtes NVD.
- **Dictionnaire 2026.12.3** : CrowdStrike Falcon (capteur Windows, `crowdstrike:falcon`), Microsoft Intune Management Extension et OneDrive (nom court « OneDrive ») reconnus. Comptés « sans données propres » : Internet Explorer (corrigé par les mises à jour cumulatives de Windows), composants du capteur CrowdStrike, Adobe Refresh Manager, hôte .NET, module Teams pour Office, composant Click-to-Run d'Office, agent FusionInventory (aucune CVE publiée pour l'agent : le produit CPE `fusioninventory:fusioninventory` désigne le plugin pour GLPI).
- **Dictionnaire 2026.12.2 — logiciels sans données publiques** : les applications et composants intégrés à Windows (paquets système `MicrosoftWindows.*`, bibliothèques WindowsAppRuntime / UI.Xaml / .NET Native, applications du Store comme Calculatrice, Xbox, Paramètres, Explorateur de fichiers, en anglais et localisés), les désinstalleurs d'imprimantes et les aides en ligne sont comptés « sans données » au lieu de « non reconnus » (environ 70 % des installations des 300 logiciels non reconnus les plus répandus sur un parc d'essai de 4 000 postes). Les applications du Store qui ont leurs propres CVE (extensions vidéo et image, Terminal, Outil Capture d'écran, Paint 3D, Visionneuse 3D, Programme d'installation d'application, Photos, Bloc-notes…) restent à associer.

## [1.4.0] – 2026-12-21

### Ajouté
- **Avis de l'IA sur les associations** (avec GLPI MCP 1.12) : un assistant peut lister les logiciels non reconnus (nom, éditeur, versions vues, nombre d'actifs, sans machine ni entité) et les associations proposées, vérifier un produit `éditeur:produit` dans les CVE déjà collectées (plages de versions, produits proches), et donner un avis argumenté. L'avis est affiché dans *Associations* (colonne et onglet « Avis de l'IA ») ; le statut reste une décision humaine, une décision existante n'est jamais modifiée, et chaque avis est inscrit au journal des décisions.
- **Entrées du dictionnaire** : les associations validées sortent au format de `data/dictionary.json`, pour enrichir le dictionnaire livré.
- *Non reconnus* : versions vues affichées.

## [1.3.0] – 2026-12-21

### Corrigé
- **Lenteur sur un gros parc** (mesuré sur 2 500 postes, 250 000 logiciels installés, 25 000 alertes) : tableau de bord de 4,1 s à 0,6 s, liste par CVE de 13,8 s à 1,2 s. Le tableau de bord passe par des agrégats SQL (et ses compteurs ne plafonnent plus à 20 000 lignes), le calcul de priorité est mémorisé, l'état des actifs est chargé en une requête, la couverture est gardée 10 minutes, et la liste par CVE est paginée (40 CVE par page, 25 lignes par CVE, lien vers la page de la CVE pour le reste).
- **Faux positifs Windows** : les mises à jour sont traitées comme cumulatives, seul le build compte. Le message ne dit plus « KB… non installée » mais « build installé < build correctif (KB… ou ultérieure) ».
- **Filière hotpatch** : les builds hotpatch des bulletins Microsoft sont conservés à côté du build standard. Un poste hotpatch n'est plus déclaré vulnérable à tort ; sans preuve de la filière, il est « À vérifier », jamais établi. Les bulletins déjà lus sont relus automatiquement après la mise à jour.
- **Build incomplet** : une KB cumulative plus récente que celle du bulletin est reconnue (build connu par un autre bulletin).

### Ajouté
- **Toutes les CVE des produits du parc** (option, désactivée par défaut) : pour chaque produit reconnu dans l'inventaire, VulnWatch demande à la NVD toutes ses CVE et les rafraîchit tous les 7 jours, pour voir les vieilles failles que plus personne ne cite. La NVD reçoit alors la liste des produits reconnus (jamais les versions, machines ni entités, jamais les associations seulement proposées). Reprise produit par produit et page par page, budget par passage respecté.
- **Associations en masse** : cases à cocher, « tout cocher », filtre texte (logiciel, éditeur ou produit CPE, ex. `microsoft:.net`), puis valider, rejeter ou annuler la sélection avec un motif commun. Confirmation avant envoi ; chaque décision reste tracée une par une au journal.
- **Inventaire ancien** : âge affiché en clair (« À confirmer : inventaire de 53 j ») ; ces actifs sont écartés des tickets de campagne sauf demande explicite ; bouton « Demander un inventaire » dans la vue par CVE.
- **Suivi de correction** : quand un poste d'une campagne est corrigé, suivi privé « corrigé le … — exposé N j » dans le ticket.
- Couverture d'un actif : le système Windows est indiqué comme évalué à partir du build (ou partiellement sans révision) au lieu de « non évalué ».
- Tableau de bord : part du parc à l'inventaire ancien.
- Vue d'une CVE : **une ligne par actif**. Quand un poste a plusieurs logiciels concernés par la même CVE (par exemple deux composants SQL Server liés à SharePoint), ils sont regroupés sous le poste au lieu d'apparaître comme des doublons ; le titre compte les actifs, pas les lignes.
- Vocabulaire : « Par entité » au lieu de « Par client » (tableau de bord, indicateurs, export, listes), puisque le plugin suit les entités GLPI, qui ne sont pas toujours des clients.

## [1.2.0] – 2026-12-20

### Ajouté
- **Vérification à la résolution** : quand un ticket de campagne passe en « Résolu », VulnWatch demande un inventaire immédiat aux agents des postes concernés (comme « Forcer l'inventaire »), relance l'analyse, puis clôt le ticket si tout est corrigé ou le remet en cours avec un suivi qui liste ce qui reste et pourquoi (mauvaise version, agent injoignable, refus `httpd-trust`, pas d'agent). Aucun nouveau ticket.
- **Correction déclarée** : dans le nouvel onglet VulnWatch du ticket, le technicien peut déclarer un poste corrigé quand l'inventaire ne peut pas le montrer (version mal remontée, inventaire impossible), avec un motif. Tracée, visible partout, elle tombe d'elle-même dès qu'un inventaire apporte une information nouvelle.
- Action automatique `vulnwatchVerify` (toutes les 2 minutes) et réglages *Vérifier les tickets de campagne* / *Attente maximale des inventaires*.

### Sécurité
- **Appels vers les agents** : adresse et port venant du poste, VulnWatch n'appelle que les ports autorisés et les IP des réseaux de postes configurés, IP épinglée, sans proxy ni redirection, jamais de lien local.
- **Correction déclarée** : validation par une seconde personne (par défaut), durée maximale de 90 jours, droit de modifier le ticket exigé.
- **Suivis privés** : les suivis de campagne et de vérification ne sont plus visibles du demandeur.

### Corrigé
- Un poste mis à jour vers une version **encore vulnérable** restait compté hors de la campagne : le suivi passe désormais sur la nouvelle version, dans le même ticket.

## [1.1.1] – 2026-12-17

Corrections issues d'une revue de sécurité. Mise à jour recommandée.

### Sécurité
- **SSRF** : les adresses sont comparées sous forme binaire, quelle que soit leur écriture (`::ffff:7f00:1` = `127.0.0.1`). En IPv6, seule la plage publique `2000::/3` est acceptée, sans 6to4 ni Teredo.
- **Redirections** : le passage de HTTPS à HTTP est refusé ; la clé d'API n'est plus transmise à un autre serveur.
- **Associations** : elles valent pour toutes les entités, donc la page, les décisions, l'import et l'export sont réservés au droit `plugin_vulnwatch_config`.
- **Risque accepté** : le validateur doit être une autre personne que l'auteur, avec un compte actif et le droit *Modifier* de VulnWatch dans l'entité de l'actif.
- **Secrets** : la clé d'API NVD et le proxy sortant sont chiffrés en base par GLPI et ne sont plus réaffichés. La mise à jour chiffre les valeurs déjà enregistrées.

### Documentation
- Limite du proxy sortant face au *DNS rebinding* ; échappement des notifications vérifié sur GLPI 11 et 12.

## [1.1.0] – 2026-12-17

### Ajouté
- **Sources** : EPSS (probabilité d'exploitation, intégrée à la priorité) ; CVE.org et CISA Vulnrichment pour les CVE pas encore analysées par la NVD ; avis Debian, Ubuntu et Red Hat (rétroportages reconnus, dérivées Rocky / Alma / Oracle) ; bulletins Microsoft pour Windows (build corrigé et KB).
- **Windows** : comparaison du build complet remonté par GLPI Agent ≥ 1.5 au build corrigé ; sans révision, recherche de la KB dans l'inventaire, sinon « À vérifier ».
- **Risque accepté** par actif et par CVE : motif, échéance (un an au plus), validateur, révocation, retour automatique à échéance.
- **Alertes** par les notifications GLPI (nouvelle P1, entrée au catalogue KEV, régression, acceptation échue), regroupées par client. Aucun ticket automatique.
- **Indicateurs** : délai de correction par priorité, P1 ouvertes depuis plus de N jours par client, évolution mensuelle ; **export CSV** par client.
- **Dictionnaire d'associations** livré (95 logiciels courants, produits CPE vérifiés), onglet « Non reconnus », **import / export** des associations entre instances.
- Couverture plus juste : pilotes, runtimes, correctifs KB, systèmes et logiciels sans données publiques comptés à part.

### Modifié
- Tableau de bord repensé : tuiles cliquables (P1, exploitées, à vérifier, régressions), liste compacte des CVE à traiter, santé de la veille condensée, affichage adapté au téléphone.

### Corrigé
- Comparaison des versions Debian / Ubuntu quand l'*epoch* n'est présent que d'un côté.
- Une alerte est envoyée à chaque nouvelle régression, et plus seulement à la première.

## [1.0.0] – 2026-11-26

Première version.

- Croisement de l'inventaire GLPI Agent avec la NVD, le catalogue CISA KEV et des flux RSS / Atom (flux CERT-FR préremplis).
- Correspondances expliquées : établie, à vérifier, non évaluée, corrigée ; suivi des corrections et des régressions au fil des inventaires.
- Vue par CVE avec les actifs concernés, onglet sur chaque actif, priorité expliquée.
- Tickets de campagne créés à la demande uniquement.
- Droits et entités natifs de GLPI, protections SSRF et XXE, rapprochement local.
- Compatible GLPI 11 et GLPI 12.

[1.1.1]: https://github.com/mars-ice-cream/vulnwatch/releases/tag/v1.1.1
[1.1.0]: https://github.com/mars-ice-cream/vulnwatch/tree/v1.1.0
[1.0.0]: https://github.com/mars-ice-cream/vulnwatch/tree/v1.0.0
