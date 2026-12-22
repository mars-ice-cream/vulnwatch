# VulnWatch : veille vulnérabilités pour GLPI 11 et 12

VulnWatch croise l'inventaire déjà remonté par GLPI Agent avec des sources de vulnérabilités (NVD, CVE.org avec CISA Vulnrichment, avis Debian / Ubuntu / Red Hat, bulletins Microsoft pour Windows, CISA KEV, EPSS, flux RSS/Atom configurables) et suit les corrections au fil des inventaires. Il ne demande pas d'agent supplémentaire ni de scanner réseau, et fonctionne sans OpenVAS ni Wazuh.

Il répond à quatre questions, dans les fiches GLPI :

1. **Qui est concerné ?** La vue principale est organisée **par CVE** : une entrée par CVE, triée par priorité, et dedans tous les actifs concernés (entité, dernier inventaire, version, statut, raison). Il existe aussi une vue par logiciel et un onglet *Vulnérabilités* sur chaque ordinateur, téléphone, matériel réseau ou imprimante.
2. **Pourquoi ?** Chaque résultat affiche la source, le produit CPE retenu, la version relevée, la règle appliquée (bornes incluses ou exclues), la date d'inventaire, le niveau de confiance et la liste des raisons.
3. **Quoi traiter d'abord ?** La priorité combine gravité CVSS, exploitation connue (KEV), probabilité d'exploitation à 30 jours (EPSS), criticité et exposition de l'actif ; ses critères sont visibles. La confiance (fiabilité de la détection) est affichée séparément.
4. **La correction est-elle appliquée ?** Le statut *Corrigé* n'est posé que si un inventaire plus récent et non ancien montre que la condition n'est plus remplie (logiciel mis à jour ou retiré). Si la version vulnérable revient, une régression est signalée.

Le plugin **suit** les corrections, il n'installe rien. Les nouveautés importantes (nouvelle P1, CVE du parc entrée au KEV, régression, acceptation de risque échue) sont envoyées par les **notifications natives de GLPI**, jamais par des tickets automatiques.

## Statuts

| Statut | Signification |
|---|---|
| Correspondance établie | association logiciel → produit fiable ET version dans la plage affectée ET aucune condition invérifiable |
| À vérifier | produit probable (association proposée), condition de la source invérifiable (OS, configuration AND, mise à jour), critère sans borne, produit déduit du texte d'un CNA sans CPE, paquet Linux sans avis de sa distribution, distribution dérivée (Rocky, Alma…) |
| Non évalué | version absente ou non comparable, produit non reconnu, type d'actif ou source non couverts |
| Corrigé | nouvel inventaire récent : version hors plage (*mis à jour*) ou logiciel absent (*retiré*) |
| Correction non confirmée | la version a disparu, mais sans inventaire plus récent, ou avec un inventaire trop ancien |
| Clos | la source ne considère plus la version comme affectée, l'association a été rejetée, ou GLPI a recréé l'enregistrement logiciel avec la même version |

Un inventaire ancien, une machine qui ne remonte plus ou une source en erreur ne font **jamais** passer une alerte à *Corrigé*. Une absence de résultat est toujours affichée avec la couverture réelle (logiciels rapprochés, non reconnus, sans version, actifs à l'inventaire ancien).

## Installation

Prérequis : GLPI 11.0.x (PHP ≥ 8.2) ou GLPI 12.0.x (PHP ≥ 8.3, exigé par GLPI 12), extensions curl, dom, libxml et json, inventaire natif activé, actions automatiques GLPI en mode CLI recommandé.

Le paquet se télécharge sur la page [Releases](https://github.com/mars-ice-cream/vulnwatch/releases/latest) du dépôt. L'historique des versions est dans [CHANGELOG.md](CHANGELOG.md).

```bash
cd /var/www/glpi/plugins
tar xjf glpi-vulnwatch-1.3.0.tar.bz2          # crée plugins/vulnwatch
php bin/console plugin:install vulnwatch -u <admin>
php bin/console plugin:activate vulnwatch
```

L'installation crée 16 tables `glpi_plugin_vulnwatch_*`, deux droits de profil, deux actions automatiques, un modèle de notification et quatre notifications. La désinstallation supprime les tables, les droits, les notifications et la configuration du plugin.

**Mise à jour (depuis 1.0.0 ou 1.1.0)** : remplacer le dossier `plugins/vulnwatch` puis relancer les deux mêmes commandes. GLPI désactive le plugin tant que la mise à jour n'est pas faite ; `plugin:install` ajoute les colonnes et tables manquantes sans toucher aux données (alertes, tickets, associations, flux). Les CVE déjà marquées KEV et les alertes existantes sont enregistrées sans notification, pour ne pas envoyer tout l'historique d'un coup.

### Droits (Administration > Profils > onglet Vulnérabilités)

- `plugin_vulnwatch` : **Lire** (consulter, indicateurs, export), **Modifier** (traiter la veille, criticité/exposition d'un actif, accepter ou révoquer un risque), **Créer** (tickets de campagne ; le droit natif de création de ticket est aussi exigé).
- `plugin_vulnwatch_config` : **Lire**, **Modifier** (associations logiciel → produit, import/export des associations, flux, versions cibles, paramètres). Les associations valent pour toutes les entités : seul ce droit d'administration permet de les voir et de les changer, pour qu'un technicien d'une entité ne puisse pas masquer une détection dans les autres.

À l'installation, les profils qui ont le droit de modifier la configuration GLPI reçoivent tous les droits du plugin.

### Actions automatiques (Configuration > Actions automatiques)

| Action | Fréquence | Rôle |
|---|---|---|
| `vulnwatchCollect` | 1 h | flux, NVD, CVE.org, avis de distributions, KEV, EPSS : chaque connecteur est isolé, l'échec de l'un n'arrête pas les autres |
| `vulnwatchAnalyze` | 1 jour, entre 22 h et 6 h | rapprochement local, suivi des corrections, fins de vie, alertes et notifications ; seuls les résultats qui changent sont écrits |
| `vulnwatchMaintenance` | 1 semaine, entre 1 h et 5 h | entretien de la base : résultats inutiles, historique ancien (durées réglables), reconstruction des tables pour rendre la place disque |
| `vulnwatchVerify` | 2 min | vérification des tickets de campagne passés en « Résolu » (inventaire forcé, puis clôture ou réouverture), et demandes manuelles des boutons « Lancer … maintenant » de la configuration ; ne fait rien s'il n'y a rien à faire |

Commande manuelle : `php bin/console plugins:vulnwatch:run --step=collect|analyze|all` (avec `--budget=N` pour interroger N CVE par source pendant ce passage ; sans l'option, le réglage « Lot NVD par exécution » s'applique). Sur un serveur partagé, la lancer en basse priorité : `nice -n 19 ionice -c3 php bin/console plugins:vulnwatch:run --step=analyze`.

**Mise à jour vers 1.5 sur un gros parc** : après « Mettre à jour » dans *Configuration > Plugins*, lancer une fois `php bin/console plugins:vulnwatch:run --step=maintenance` (ou le bouton « Lancer l'entretien maintenant ») (en basse priorité, hors heures de travail) pour supprimer d'un coup les résultats inutiles accumulés par les versions précédentes et rendre la place sur le disque (un DELETE seul ne réduit pas les fichiers InnoDB ; `--optimize` reconstruit les deux tables de résultats, bloquées en écriture pendant l'opération), puis `--step=analyze`. Les dates enregistrées par le plugin (`date_eval`, `date_first_seen`…) suivent le fuseau du PHP du serveur GLPI, souvent UTC : en tenir compte dans une requête de suivi.

Les boutons « Lancer l'analyse / la collecte maintenant » ne font pas le travail dans la page (limites de temps et de mémoire du web) : ils déposent une demande que `vulnwatchVerify` exécute dans les 2 minutes, à toute heure. Le cron de GLPI doit donc tourner (mode CLI conseillé).

Aucune action automatique ne crée de ticket : les tickets ne naissent que d'un clic sur une alerte.

## Compatibilité GLPI 11 / 12

Un seul paquet fonctionne sur les deux versions. Les versions 1.1.x ont été testées sur GLPI 11.0.14 et 12.0.3 (la 1.0.0 sur 11.0.9 et 12.0.1) : installation, désinstallation, chargement de toutes les classes, suite d'intégration complète, pages en navigateur et action automatique lancée par le cron natif.

- **Propriétés typées.** GLPI 12 type les propriétés héritées (`$rightname`, `$dohistory`) et PHP exige la même déclaration dans les classes filles. Les classes de base `GlpiPlugin\Vulnwatch\Compat\*` sont donc chargées depuis `compat/glpi11/` ou `compat/glpi12/` selon `GLPI_VERSION` (voir `setup.php`).
- **Fonctions supprimées.** `Html::displayRightError()` est remplacé par `Glpi\Exception\Http\AccessDeniedHttpException`, disponible dans les deux versions.
- **CSRF.** GLPI 11 utilise un jeton ajouté par `Html::closeForm()`, GLPI 12 contrôle les en-têtes `Origin` et `Sec-Fetch-Site`. Le plugin n'a rien à faire : une requête intersite forgée est refusée (403) dans les deux cas.
- **Inventaire en GLPI 12.** GLPI 12 exige de choisir explicitement le mode d'authentification des agents (*Administration > Inventaire > Configuration > En-tête d'autorisation*). Sans ce réglage, l'inventaire est refusé et le plugin n'a rien à analyser.

Pour vérifier un autre correctif de GLPI : `php tests/load_classes.php /chemin/glpi` charge chaque classe du plugin sur le cœur indiqué.

## Configuration

**Outils > Vulnérabilités > Configuration**

- **NVD** : clé d'API facultative (augmente le débit autorisé). Deux modes :
  - *CVE citées* (par défaut) : seules les CVE citées par les flux ou ajoutées à la main sont demandées, une par une ;
  - *incrémental* : toutes les CVE modifiées depuis la dernière synchronisation (il part de 7 jours en arrière et ne rattrape pas l'historique).
  En complément, l'option **Toutes les CVE des produits suivis** (désactivée par défaut) part des produits au lieu de l'actualité : VulnWatch demande à la NVD toutes leurs CVE, puis les rafraîchit tous les 7 jours. Une vieille faille WinRAR ou 7-Zip que personne ne cite plus remonte ainsi quand même. Deux choix pour *Produits interrogés* : **le dictionnaire du plugin** (par défaut : 97 produits, liste figée, la même pour tous, présents ou non dans le parc, donc rien n'est révélé) ou **les produits reconnus dans le parc** (associations automatiques ou validées : couvre tout ce qui est reconnu, mais la NVD reçoit la liste, `rarlab:winrar`, `mozilla:firefox`…, sans version, machine ni entité). Une clé d'API est vivement conseillée (0,7 s entre deux requêtes au lieu de 6 s). L'avancement est mémorisé produit par produit et page par page.
  L'URL de l'API peut pointer vers un miroir interne.
- **CISA KEV** : met à jour les CVE déjà suivies. L'option « suivre toutes » importe tout le catalogue.
- **Inventaire ancien** : 30 jours par défaut.
- **Sécurité HTTP** : délai et taille maximum, ports autorisés, liste des sources internes autorisées, proxy.
- **Journal des décisions** : associations, veille, tickets, flux, cibles, contextes d'actifs.

### Flux RSS / Atom (Outils > Vulnérabilités > Flux de veille)

Chaque flux a : nom, URL, activation, fréquence (15 min à 7 jours), entité destinataire (récursive ou non), filtres facultatifs (mots à inclure ou exclure), bouton *Tester la récupération* (n'enregistre rien), bouton *Synchroniser maintenant*. Son état indique la dernière tentative, la dernière réussite et la dernière erreur.

**Flux officiels pré-renseignés** : à la première installation, le plugin ajoute les flux du CERT-FR (ANSSI), actifs et visibles par toutes les entités :
- Avis de sécurité : `https://www.cert.ssi.gouv.fr/avis/feed/`
- Alertes de sécurité : `https://www.cert.ssi.gouv.fr/alerte/feed/`

Un flux officiel supprimé ne revient pas tout seul ; le bouton **Ajouter les flux officiels manquants** de la liste des flux le remet. Le bouton **Ajouter un flux** permet d'en déclarer d'autres (éditeur, constructeur, source interne autorisée).

Toutes les pages du plugin ont une barre de navigation (tableau de bord, par CVE, par logiciel, veille, associations, flux, versions cibles, configuration).

Fonctionnement :
- les articles sont dédupliqués par flux et identifiant (y compris les doublons dans une même réponse) ;
- les CVE sont extraites du titre, du résumé, du HTML et des liens ;
- une même CVE peut être reliée à plusieurs bulletins, et chaque lien est conservé ;
- un article qui cite une CVE reste un **signal de veille**, pas une détection ;
- les articles sans CVE vont dans **Veille à vérifier**, où l'on peut lier une CVE à la main, marquer l'article traité ou l'écarter.

### Versions cibles et fin de support (Outils > Vulnérabilités > Versions cibles)

Pour un logiciel et une entité, on peut définir la version approuvée, la branche en fin de support et/ou la date de fin de support, ainsi que la source de la règle. La vue *Par logiciel* distingue « affectée par une CVE », « sous la version cible » et « fin de support ». La version cible approuvée est celle proposée dans les tickets ; ce n'est pas forcément la dernière version publiée.

### Associations (Outils > Vulnérabilités > Associations)

Les noms inventoriés sont normalisés (version, architecture, langue et suffixes juridiques retirés), puis rapprochés des produits CPE cités par les CVE suivies :

- **auto** : dictionnaire livré avec le plugin, ou nom ET éditeur concordants avec un seul candidat ;
- **proposée** : même nom mais éditeur différent, inclusion, ou plusieurs candidats. Les résultats correspondants restent *À vérifier*.

Valider ou rejeter une association est une décision tracée, réutilisée par toutes les analyses suivantes. On peut le faire ligne par ligne ou **en masse** : filtrer (par exemple `sql server` ou `microsoft:.net`), cocher les lignes ou tout cocher, puis valider, rejeter ou annuler la sélection avec un motif commun. Chaque décision reste tracée individuellement. On peut aussi saisir une association à la main.

**Dictionnaire livré** (`data/dictionary.json`) : 95 logiciels courants en France (navigateurs, PDF, archiveurs, prise en main à distance, VPN, sauvegarde, antivirus, outils Dell / HP / Intel, serveurs, .NET, VMware, AutoCAD…) avec les variantes de noms remontées par GLPI Agent. Chaque produit CPE a été contrôlé dans les données de la NVD. Si l'éditeur inventorié ne correspond pas (« Chrome » publié par un inconnu), l'association n'est que *proposée*. Le dictionnaire classe aussi ce qui n'a pas de données publiques (pilotes, runtimes Visual C++, correctifs KB, systèmes d'exploitation, logiciels de gestion comme Sage ou EBP) : ces logiciels sont comptés à part dans la couverture au lieu de gonfler les « non reconnus ».

**Non reconnus** : un onglet liste les logiciels installés sans produit reconnu, du plus répandu au moins répandu, avec un formulaire pour les associer directement.

**Avis de l'IA** (1.4, avec le plugin [GLPI MCP](https://github.com/mars-ice-cream/glpimcp) 1.12 ou plus) : un assistant IA peut relire les non reconnus et les associations proposées, vérifier un produit dans les CVE déjà collectées, et donner un **avis argumenté** (« d'accord », ou « rejet suggéré : composant SSRS, pas SharePoint Server »). Un avis n'est jamais une décision : il s'affiche dans la colonne *Avis de l'IA* et l'onglet du même nom, et seule une personne valide ou rejette. Une association nouvelle proposée par l'assistant entre au statut *proposée* (résultats *À vérifier* seulement). Une décision humaine n'est jamais modifiée. L'assistant ne supprime rien et ne touche pas aux règles de calcul. Droits : ceux de cette page (configuration VulnWatch en lecture, en modification pour donner un avis) ; côté GLPI MCP, le type d'action « Relecture des associations VulnWatch » est désactivé par défaut.

**Import / export** : les décisions (validées, rejetées, et en option les automatiques) s'exportent en JSON et s'importent sur une autre instance GLPI. Le fichier ne contient que des noms de logiciels et des produits CPE, ni machine, ni entité, ni personne. À l'import, les noms sont renormalisés localement, les lignes invalides refusées, et une décision locale contraire est conservée sauf si l'on coche « Remplacer ». Chaque import est inscrit au journal des décisions.

## Sources de vulnérabilités

| Source | Apport | Quand elle est interrogée |
|---|---|---|
| NVD | critères CPE et plages de versions, CVSS | CVE citées par les flux (ou toutes les CVE modifiées en mode incrémental, et toutes les CVE des produits suivis si l'option est activée) |
| CVE.org (CVE 5) | critères de l'éditeur (CNA) et de la CISA (*Vulnrichment*, ADP), CVSS, description | seulement pour les CVE que la NVD n'a pas encore analysées ; les critères NVD remplacent ceux de CVE.org dès qu'ils arrivent |
| Avis Debian / Ubuntu (OSV) et Red Hat (Security Data API) | version corrigée **par la distribution**, rétroportages compris, paquets binaires | seulement pour les distributions présentes dans l'inventaire ; Rocky, Alma, Oracle Linux et CentOS Stream utilisent les avis Red Hat avec une confiance réduite |
| Bulletins Microsoft (avis CSAF du MSRC) | pour chaque version de Windows, build qui corrige et KB | seulement pour les CVE Windows, et seulement si des postes Windows sont inventoriés |
| CISA KEV | exploitation active confirmée ; si aucune plage de versions n'est publiée, rapprochement par le nom du produit et de l'éditeur (*À vérifier*, jamais établi) | catalogue complet |
| endoflife.date | fin de support des systèmes et logiciels (page *Fins de vie*) | une fois par semaine, pour une liste figée de produits |
| EPSS (FIRST) | probabilité d'exploitation dans les 30 jours et centile | une fois par jour, par lots de 100 CVE |
| Flux RSS / Atom | CVE citées, bulletins sans CVE à relire | selon la fréquence de chaque flux |

**Paquets Linux.** Un serveur Ubuntu en `openssh-server 1:9.6p1-3ubuntu13.5` n'est plus « À vérifier » : l'avis Ubuntu indique un correctif en `1:9.6p1-3ubuntu13.3`, la version installée est supérieure (rétroportage), donc aucune alerte. En `1:9.6p1-3ubuntu13`, l'alerte est établie avec la version corrigée de la distribution. L'avis porte sur le paquet source (`openssh`) ; le plugin rattache les paquets binaires (`openssh-server`) grâce à la liste fournie par la distribution. La source de chaque décision est affichée (*avis distrib.*, *CVE.org*).

**Windows.** GLPI Agent (≥ 1.5) remonte le build complet de Windows : noyau `10.0.22631` plus révision `22631.4602` dans le champ *service pack*. Le plugin le compare au build qui corrige, publié par Microsoft pour cette version précise (Windows 10 22H2, Windows 11 23H2, Server 2022…, client ou serveur, x64 ou ARM64) :
- build égal ou supérieur au build correctif → non affecté : les mises à jour sont cumulatives, **seul le build compte**, la KB n'est qu'un repère ;
- build inférieur → alerte établie (« build installé 10.0.22631.3880 < build correctif 10.0.22631.4037 : mise à jour de sécurité manquante, KB5041585 ou ultérieure ») ;
- **filière hotpatch** (Windows 11 24H2/25H2 Enterprise, Server 2025 avec Autopatch) : Microsoft publie pour le même mois un build hotpatch, plus bas que le build standard. Le plugin garde les deux. Un poste au build hotpatch ou au-delà, avec la KB hotpatch inventoriée → non affecté ; sans la KB → *À vérifier* (corrigé s'il est bien en filière hotpatch), jamais établi ;
- révision inconnue (agent plus ancien) → non affecté si la KB du bulletin est inventoriée, **ou une KB cumulative plus récente** dont le build est connu par un autre bulletin ; sinon *À vérifier*, jamais établi.

Une mise à jour de Windows constatée par un inventaire récent fait passer l'alerte à *Corrigé* (« build 10.0.22631.3880 → 10.0.22631.4602 »), et un suivi privé « corrigé le … — exposé N j » s'ajoute au ticket de campagne. Les tickets de campagne Windows sont regroupés par entité et par version de Windows.

**Inventaire ancien.** Au-delà du seuil (30 jours par défaut, soit un cycle de Patch Tuesday), le constat est affiché « À confirmer : inventaire de 53 j » : le poste a pu être mis à jour depuis. Ces actifs sont laissés de côté à la création d'un ticket de campagne (sauf case à cocher) et le bouton **Demander un inventaire** de la vue par CVE les fait remonter tout de suite (même appel et mêmes garde-fous que la vérification à la résolution). Le tableau de bord indique la part du parc à l'inventaire ancien.

**EPSS dans la priorité** : +20 points à partir de 50 % de probabilité, +10 à partir de 10 %, +3 à partir de 1 %. Le score et le centile sont affichés sur chaque CVE.

## Acceptation de risque

Dans la vue par CVE, on coche des actifs puis **Accepter le risque…** : motif obligatoire, échéance obligatoire (un an au plus), validateur obligatoire : une autre personne que l'auteur, avec un compte actif et le droit *Modifier* de VulnWatch dans l'entité de l'actif. Une acceptation porte sur un couple actif × CVE.

- Pendant sa validité, l'alerte sort des listes « à traiter », des tickets de campagne et des alertes ; elle reste visible (badge *Risque accepté jusqu'au…*) et comptée à part.
- À l'échéance, l'alerte revient automatiquement et une notification « acceptation échue » est envoyée.
- La page **Risques acceptés** liste les acceptations en cours, échues et révoquées ; une acceptation peut être révoquée avec un motif. Tout est inscrit au journal des décisions.

## Alertes (notifications GLPI)

À chaque analyse, le plugin repère :

| Événement | Déclencheur |
|---|---|
| Nouvelle vulnérabilité P1 | une correspondance établie atteint la priorité P1 (nouvel actif, nouvelle CVE, ou hausse EPSS / KEV) |
| CVE du parc entrée au KEV | une CVE présente sur un actif vient d'être ajoutée au catalogue CISA |
| Régression | une version vulnérable réapparaît après correction |
| Acceptation de risque échue | l'échéance est dépassée et la vulnérabilité est toujours présente |

Les alertes sont regroupées par entité et par type, puis envoyées par les notifications GLPI (courriel et/ou notification dans GLPI). Destinataires par défaut : administrateur GLPI, administrateur de l'entité et profils qui configurent VulnWatch ; ils se modifient dans *Configuration > Notifications* (notifications « VulnWatch : … », modèle « VulnWatch – alertes »). Les notifications GLPI doivent être activées. Une même alerte n'est jamais envoyée deux fois, et les risques acceptés n'en déclenchent pas.

## Indicateurs et export par entité

La page **Indicateurs** donne, sur le périmètre de l'utilisateur :

- le délai moyen et médian de correction par priorité (12 derniers mois, corrections observées dans l'inventaire) ;
- par entité : alertes ouvertes, P1 ouvertes, P1 ouvertes depuis plus de N jours (N réglable), ancienneté de la plus vieille P1, risques acceptés, corrections sur 12 mois ;
- l'évolution mois par mois : nouvelles détections, corrections, stock ouvert en fin de mois et P1.

L'**export CSV** par entité (séparateur point-virgule, UTF-8, s'ouvre dans Excel ou LibreOffice) contient les alertes ouvertes ou tout l'historique, sous-entités en option : CVE, priorité, CVSS, EPSS, KEV, actif, logiciel, version, version corrigée, statut, confiance, source, suivi, dates, acceptation de risque et ticket. Il respecte le périmètre d'entités de l'utilisateur.

## Tickets de campagne (manuels uniquement)

Dans la vue par CVE (ou sur la fiche d'une CVE, ou dans l'onglet d'un actif), on coche des actifs — une case permet de cocher tous les actifs d'une CVE — puis on clique **Créer ou compléter le ticket de campagne**. Aucun ticket n'est jamais créé automatiquement, pour ne pas polluer la file de tickets.

- Il y a un ticket par **entité × logiciel × version cible**, pas un par machine ni par CVE.
- Les actifs sont liés au ticket (lien natif), avec les CVE, la version relevée, la version corrigée et la raison de l'alerte.
- Si un ticket ouvert existe déjà, le plugin ajoute un suivi qui ne liste que les nouveaux éléments, et le titre est mis à jour avec le nombre réel d'actifs. Les alertes déjà rattachées ne créent jamais de doublon.
- Un ticket résolu ou clos ouvre une nouvelle campagne au besoin.
- La correction est vérifiée au prochain inventaire de chaque actif, ou tout de suite quand le technicien passe le ticket en « Résolu » (ci-dessous).

## Vérification à la résolution (inventaire forcé)

Quand le technicien passe un ticket de campagne en **Résolu**, VulnWatch vérifie le travail au lieu de le croire sur parole :

1. Il demande un **inventaire immédiat** à l'agent de chaque poste concerné, exactement comme le bouton « Forcer l'inventaire » de GLPI (`GET /now` sur l'agent). Rien n'est installé ni exécuté sur les postes. La demande part de l'action automatique, pas pendant l'enregistrement du ticket.
2. Dès que les inventaires sont revenus (ou au bout du délai, 2 h par défaut), il **relance l'analyse**.
3. **Tout est corrigé** : suivi avec le bilan, solution approuvée, **ticket clos**.
   **Il reste des postes** : suivi avec la liste et la raison pour chacun (« pas encore la bonne version (installée : 130.0, attendue : 131.0.2 ou plus) », « inventaire non reçu (l'agent a refusé la demande : ajouter le serveur GLPI à httpd-trust) », « aucun agent »…), solution refusée, **ticket remis en cours**. Le technicien corrige et repasse en « Résolu » : la vérification se relance.

Aucun nouveau ticket n'est créé. Si le ticket est rouvert ou clos à la main pendant l'attente, la vérification s'annule sans rien toucher. Les risques acceptés comptent comme traités.

**Échappatoire.** Quand le poste est bien corrigé mais que l'inventaire ne peut pas le montrer, le technicien le déclare dans l'onglet **VulnWatch** du ticket, ligne par ligne, avec ce qu'il a fait et constaté :
- *Corrigé, mais l'inventaire remonte mal la version* : valable tant que l'inventaire remonte la même version ; tombe dès qu'une autre version remonte ;
- *Corrigé, mais l'inventaire du poste est impossible* : valable jusqu'au prochain inventaire reçu, qui fait alors foi.

Garde-fous :
- **validation par une seconde personne** (activée par défaut) : la déclaration ne compte qu'une fois validée par un autre compte ayant le droit *Modifier* de VulnWatch ; on ne valide jamais sa propre déclaration ;
- **durée maximale** de 90 jours (réglable), après quoi elle est à reconfirmer ;
- tracée au journal des décisions (auteur, validateur, motif), affichée partout comme « Correction déclarée » (ou « à valider ») et listée dans le suivi de clôture ;
- elle ne masque jamais une régression : elle tombe dès que l'alerte est corrigée ou close ;
- les lignes déclarées restent comptées comme ouvertes dans les indicateurs ;
- déclarer ou valider exige le droit *Modifier* de VulnWatch **et** le droit de modifier le ticket.

Les suivis écrits par VulnWatch sont **privés** : noms de postes, versions, CVE et indices de configuration ne sont pas visibles du demandeur.

**Côté agents** : serveur HTTP de GLPI Agent actif (par défaut), port 62354 ouvert **uniquement depuis l'IP du serveur GLPI** (règle de pare-feu), et adresse du serveur GLPI dans `httpd-trust`. Un poste éteint, hors VPN ou injoignable est signalé comme tel et n'est pas attendu. La vérification se désactive et le délai se règle dans la configuration.

**Appels vers les agents** : l'adresse et le port d'un agent viennent de l'inventaire, donc du poste lui-même. Pour qu'un poste compromis ne puisse pas faire appeler une autre machine par le serveur GLPI, VulnWatch n'appelle que les **ports autorisés** (62354 par défaut) et les IP situées dans les **réseaux des postes** configurés (réseaux privés RFC 1918 par défaut). Le nom est résolu une fois et l'IP épinglée (pas de *DNS rebinding*), sans proxy ni redirection ; jamais d'adresse de lien local (dont les métadonnées cloud 169.254.169.254). L'appel est toujours `GET /now`, la réponse est ignorée. Un agent hors de ces règles est signalé « non autorisé » dans le suivi.

## Données transmises à l'extérieur

Le rapprochement est **entièrement local** : aucun nom de logiciel, version, machine ou entité ne quitte GLPI.

| Connecteur | Requête sortante |
|---|---|
| Flux | `GET` de l'URL du flux (en-têtes If-None-Match / If-Modified-Since) |
| NVD, mode par défaut | `GET …/cves/2.0?cveId=CVE-AAAA-NNNN` + en-tête `apiKey` si configurée |
| NVD, mode incrémental | `GET …/cves/2.0?lastModStartDate=…&lastModEndDate=…&startIndex=…` |
| NVD, option « toutes les CVE des produits suivis », dictionnaire (par défaut) | `GET …/cves/2.0?virtualMatchString=cpe:2.3:*:éditeur:produit&startIndex=…` pour les 97 produits du dictionnaire du plugin, présents ou non dans le parc : ne révèle rien |
| NVD, même option, « produits reconnus dans le parc » | même requête pour la **liste des produits reconnus dans le parc**, sans version, machine ni entité |
| endoflife.date | `GET https://endoflife.date/api/v1/products/{produit}` pour une liste figée d'une vingtaine de produits, la même pour tous |
| KEV | `GET` du catalogue JSON complet, sans paramètre |
| CVE.org | `GET …/api/cve/CVE-AAAA-NNNN`, seulement pour les CVE sans critères NVD |
| Avis Debian / Ubuntu | `GET https://api.osv.dev/v1/vulns/DEBIAN-CVE-…` ou `UBUNTU-CVE-…`, seulement pour les distributions présentes dans le parc |
| Avis Red Hat | `GET https://access.redhat.com/hydra/rest/securitydata/cve/CVE-….json`, si RHEL ou une dérivée est présente |
| EPSS | `GET https://api.first.org/data/v1/epss?cve=CVE-…,CVE-…` (100 identifiants par requête) |
| Bulletins Microsoft | `GET https://msrc.microsoft.com/csaf/advisories/AAAA/msrc_cve-aaaa-nnnn.json`, seulement pour les CVE Windows |

**Relecture par un assistant IA** (GLPI MCP, désactivée par défaut) : quand un administrateur l'active, les **noms de logiciels, éditeurs et versions inventoriés** (et le nombre d'actifs) sont lus par l'assistant IA, donc envoyés au fournisseur de l'IA utilisée. Jamais les noms de machines, les entités ni les personnes. C'est un flux distinct de celui des sources ci-dessus, à valider selon votre politique.

Hors choix « produits reconnus dans le parc », toutes ces requêtes ne portent que des identifiants CVE publics. Le choix de la source Debian, Ubuntu ou Red Hat révèle seulement qu'au moins une machine de cette famille existe. Chaque source se désactive et son URL se remplace (miroir interne) dans la configuration.

## Sécurité

- Les droits et le périmètre d'entités GLPI sont appliqués aux listes, fiches, compteurs, onglets, tickets et flux (un flux non récursif de l'entité A est invisible depuis B). Les identifiants forgés sont revérifiés côté serveur.
- **SSRF** : seuls http et https sont acceptés, sur les ports autorisés, sans identifiants dans l'URL. Le plugin résout le DNS lui-même puis épingle l'IP (pas de *DNS rebinding*). Les adresses sont comparées sous forme binaire, quelle que soit leur écriture (`::ffff:7f00:1` = `127.0.0.1`). Sont refusées les adresses privées, loopback, link-local, CGNAT, métadonnées cloud et réservées ; en IPv6, seule la plage publique `2000::/3` est acceptée, sans 6to4 ni Teredo (qui transportent une IPv4 arbitraire). Chaque redirection est revalidée (3 au maximum), le passage de HTTPS à HTTP est refusé, et la clé d'API n'est pas transmise à un autre serveur. Une source interne ne passe que si elle figure dans la liste d'autorisation.
- **XML** : tout DOCTYPE ou ENTITY est refusé (XXE, *billion laughs*) et `LIBXML_NONET` est actif. Taille et délai sont limités.
- **Affichage** : le contenu des flux est réduit au texte brut puis échappé, et les liens autres que `http(s)` sont supprimés. Les formulaires utilisent le jeton CSRF natif.
- **Secrets** : la clé d'API NVD et le proxy sortant (qui peut contenir un identifiant) sont chiffrés en base avec la clé de GLPI et ne sont jamais réaffichés. La migration chiffre les valeurs saisies en clair par les versions précédentes.
- **Proxy sortant** : avec un proxy, c'est lui qui résout les noms ; l'épinglage d'IP ne s'applique plus et la protection contre le *DNS rebinding* dépend alors du proxy. À réserver à un proxy maîtrisé.
- **Courriels** : les valeurs venues de l'inventaire (noms de logiciels, de machines) sont échappées par GLPI dans les notifications HTML (vérifié sur GLPI 11 et 12).
- Aucune modification du cœur de GLPI.

## Fins de vie

La page *Fins de vie* liste les systèmes et logiciels dont l'éditeur ne publie plus de correctifs de sécurité, ou n'en publiera plus dans les 6 mois : c'est un risque même sans CVE connue (Windows 10 22H2 depuis octobre 2025, PHP 7.4, Firefox ESR 115…). La branche est déterminée à partir de l'inventaire : version et édition de Windows (Famille/Pro ou Entreprise/Éducation, LTSC), branche majeure ou majeure.mineure des logiciels. Chaque ligne indique la date de fin, la dernière version publiée de la branche et les actifs concernés ; le tableau de bord et l'onglet de l'actif le rappellent.

Les données viennent de [endoflife.date](https://endoflife.date) pour une **liste figée de produits** (la même pour toutes les instances, présents ou non dans le parc) : rien ne sort de l'inventaire. Un produit indisponible garde ses données précédentes. Désactivable dans la configuration ; l'URL se remplace par un miroir.

## Langues

Interface en français et en anglais, selon la langue de l'utilisateur GLPI (les variantes du français restent en français). Les chaînes sont dans `locales/` ; après une modification :

```bash
pip install polib
python3 tools/i18n.py build    # extrait les chaînes (locales/vulnwatch.pot), met à jour les .po et compile les .mo
python3 tools/i18n.py check    # échoue si une chaîne n'est pas traduite en anglais
```

Les explications enregistrées au moment de l'analyse (raisons d'un rapprochement, détail d'une correction) restent en français dans cette version.

## Couverture actuelle (V1) et suite

**Évalué** : logiciels inventoriés sur ordinateurs et téléphones, comparés à la NVD et à CVE.org (CPE et plages de versions), paquets Debian, Ubuntu et Red Hat (et dérivées) comparés aux avis de leur distribution, Windows comparé aux bulletins Microsoft (build, filières standard et hotpatch, KB cumulatives), enrichis par KEV (y compris par le nom pour les failles exploitées sans plage de versions), EPSS et les flux, avec cibles, fin de support et fins de vie (endoflife.date).

**Modélisé et affiché, mais « Non évalué »** :
- Microsoft Office : ses versions (16.0.x) ne se comparent pas aux produits CPE de la NVD ; classé « sans données comparables » ;
- BIOS et firmwares des postes et équipements réseau : la donnée dépend de l'agent ou de la collecte SNMP ;
- paquets Linux d'autres distributions (SUSE, Alpine, Arch…) : *À vérifier* à cause des rétroportages.

**Suite** : Office via les bulletins Microsoft, firmwares réseau, autres distributions, import optionnel des constats OpenVAS et Wazuh avec leur provenance (l'interface de connecteur est prévue pour), ponts SecIncident et GLPI MCP sans dépendance.

## Tests

```bash
php tests/unit.php                                       # logique pure, sans GLPI
php tests/load_classes.php /chemin/glpi                  # compatibilité des classes avec ce cœur GLPI
php -S 127.0.0.2:8099 tests/fixture_router.php &         # serveur de jeux de test (NVD, CVE.org, OSV, Red Hat, MSRC, EPSS, KEV, endoflife.date, flux)
php -S 127.0.0.3:62354 tests/fake_agent.php &            # faux agent GLPI qui accepte la demande d'inventaire
php -S 127.0.0.3:62355 tests/fake_agent.php &            # faux agent qui la refuse (403)
echo '127.0.0.3 VW-PC-V1 VW-PC-V2 VW-PC-V3' >> /etc/hosts # noms des postes de test → faux agents
php tests/integration.php /chemin/glpi http://127.0.0.1:8088   # instance de TEST uniquement
```

Résultats actuels (1.6.0) : 238 tests unitaires et 281 tests d'intégration réussis sur GLPI 11.0.14 comme sur GLPI 12.0.3, mise à jour 1.5.0 → 1.6.0 vérifiée sur les deux, pages contrôlées en navigateur en français et en anglais sans erreur PHP.

Le test d'intégration vide les tables du plugin et crée des entités et actifs « VW » : **ne jamais le lancer en production**.

## Licence

GPL-3.0-or-later.
