# Sécurité

## Avertissement légal

Cet outil ne doit être utilisé que sur **ton propre réseau**. Scanner un réseau qui ne t'appartient pas, ou un réseau professionnel sans accord écrit du service IT, peut enfreindre la loi et la politique de l'entreprise. Tu restes seul responsable de l'usage que tu en fais.

## Modèle de menace

| Menace | Mesure |
|---|---|
| Scan d'un réseau tiers ou d'Internet | Réseau privé attaché à la machine uniquement, ou plages de `allowed_subnets` si elles sont fixées ; refus des adresses publiques (hors RFC 1918) ; la détection écarte les VPN et les tunnels. Aucune confirmation n'est demandée sur un nouveau réseau privé : c'est à toi de ne pas lancer de scan ailleurs que chez toi |
| Accès non autorisé au dashboard | Écoute sur `127.0.0.1` par défaut, sans connexion : tout programme ou utilisateur de cet ordinateur peut donc y accéder. Jeton exigé pour toute exposition sur le LAN ; mettre `api.require_login = true` derrière un proxy |
| Site web malveillant ouvert sur le même ordinateur | Nom d'hôte non local refusé (DNS rebinding), contrôle d'origine et jeton CSRF sur chaque formulaire |
| Fuite de secrets | Secrets uniquement dans `.env` (ignoré par Git) ; gitleaks en CI et en pre-commit ; secrets jamais écrits dans les logs |
| Fuite de données du foyer | MAC, IP et noms d'appareils stockés en local uniquement ; aucune télémétrie ; envoi externe limité aux notifications choisies |
| Dépendances vulnérables | `pip-audit` et `bandit` en CI |
| Commande injectée via nmap ou ping | Sous-processus avec liste d'arguments (jamais de shell) ; cible validée par le garde-fou avant l'appel |

## Scan du réseau détecté

`nettracker discover` et la page **Réseau** envoient des paquets sur le réseau privé détecté dès leur lancement, sans confirmation. Les réponses des appareils sont traitées comme hostiles : taille bornée, XML sans entités, aucune adresse suivie hors de l'appareil qui a répondu, affichage échappé. Voir [NETWORK_SCAN.md](NETWORK_SCAN.md).

## Droits nécessaires

- **Mode passif** (table ARP du système) : aucun privilège.
- **ARP brut (scapy)** : root ou `CAP_NET_RAW` sous Linux / Raspberry Pi OS, droits administrateur et Npcap sous Windows. Ce code est isolé dans un module dédié ; le reste de l'outil tourne sans privilèges.
- **Scan de ports** : désactivé par défaut, limité aux appareils listés, avec limitation de débit.

Sous Linux, préfère accorder la capacité `CAP_NET_RAW` à l'interpréteur ou au service plutôt que de tout lancer en root. La procédure détaillée sera documentée en M2 et M6.

## Secrets

Copie `.env.example` vers `.env`. Ne committe jamais `.env`. Si un secret est publié par erreur, révoque-le immédiatement (webhook, token) puis nettoie l'historique.

## Signaler un problème

Dépôt privé : ouvre une issue avec le label `role:securite`, sans y coller de secret ni de données du foyer.


## Repli nmap M2

Le repli est désactivé par défaut et exige `scan.nmap_fallback`, le mode actif, l’option CLI active et une cible explicite privée autorisée, limitée à 256 adresses. Les arguments sont fixes et passés sans shell ; aucun scan de ports, script ou détection de services n’est demandé. Le binaire doit provenir d’une installation de confiance : il est résolu dans le `PATH`, sans élévation automatique des droits.

Le délai du sous-processus est configurable entre 1 et 120 secondes. La sortie est contrôlée après capture (1 Mio de caractères), puis analysée avec `defusedxml` sans entités ni références externes. Les IP retournées hors cible provoquent une erreur et non un repli ; les MAC multicast, nulles ou mal formées ne sont pas persistées. Cette limite après capture ne constitue pas une protection contre la consommation de mémoire d’un binaire compromis. L’absence de nmap, les erreurs de droits et les délais dépassés sont signalés avant retour au cache passif. Aucun privilège n’est ajouté automatiquement ; pas de validation sur LAN ou matériel réel.

## Liste blanche known_devices

Une MAC explicitement listée ne donne jamais d’autorisation de scan supplémentaire. Le collecteur vérifie d’abord `allowed_subnets`, puis applique la confiance à un appareil observé ; aucune sonde ou précréation n’est déclenchée par la liste. Les entrées doivent être unicast non nulles et uniques après normalisation ; la vérification de configuration n’affiche que leur nombre.

Une MAC peut être usurpée : `known` est un classement local du propriétaire, pas une authentification ni une protection contre un intrus qui copie une MAC. Les MAC privées restent marquées comme telles même lorsqu’elles sont approuvées. Les décisions `ignored` et `merged_into` ne sont pas annulées. Retirer une MAC de la liste ne révoque pas le statut déjà persisté ; le reclassement reste manuel et n’a pas encore d’interface utilisateur. Les événements historiques restent présents, aucune notification n’est introduite.

## Sondes ICMP explicites

Le premier lot M3 exige `monitor.enabled=true` et `--enable-monitoring`, uniquement
pour des identifiants explicitement sélectionnés, récemment découverts et dans
`allowed_subnets`. Aucun shell, résolution DNS ou balayage ; processus ping borné,
sans élévation de droits. `alerts.dry_run` ne bloque pas les sondes autorisées.
Une réponse ICMP n'authentifie pas la MAC et une absence de réponse ne prouve pas
une déconnexion. Les erreurs locales sont séparées des non-réponses. Les limites
Windows/locales, pare-feu et DHCP sont détaillées dans [M3_MONITORING.md](M3_MONITORING.md).
Sauvegarder la base avant la migration V2 ; l'ancien programme refusera ce schéma.

## Suppression de l'historique (`prune-history`)

`prune-history` est la seule commande qui supprime des données. Elle est conçue pour être difficile à déclencher par erreur :

- **Aperçu par défaut** : sans `--apply`, la commande compte seulement les échantillons concernés et ne modifie rien.
- **Double opt-in** : la suppression exige `retention.enabled = true` dans la config **et** `--apply` en ligne de commande. `--apply` sans `retention.enabled` est refusé avec une erreur de configuration.
- **Périmètre strict** : seules les lignes `sightings` avec `source = 'ping'` plus anciennes que `retention.keep_days` sont supprimées. Appareils, observations de découverte, états de suivi, événements et notifications ne sont jamais touchés.
- **Suppression bornée** : lots de `retention.batch_size` lignes, une transaction par lot, au plus `retention.max_batches` lots par exécution, pour limiter les verrous SQLite.
- **Aucun accès réseau** et aucun privilège particulier : la commande lit et écrit uniquement la base locale. Requêtes SQL paramétrées, aucune chaîne construite à partir d'entrées utilisateur.

La suppression est définitive : sauvegarde la base avant la première exécution avec `--apply`. Une clé de configuration invalide (valeurs hors bornes) est refusée au chargement.

## Identifications Fing (optionnelles)

L'intégration est désactivée par défaut. La lecture exige `NETTRACKER_FING_ENABLED=true`, une clé `NETTRACKER_FING_API_KEY` côté serveur (jamais dans un formulaire, un log ou le dépôt), l'accès au dashboard, un jeton CSRF, un contrôle d'origine et une confirmation explicite. La requête vise une adresse locale fixe (`127.0.0.1:49090`), sans redirection ni proxy, avec une réponse limitée à 2 Mio et 60 secondes entre deux lectures. Fing peut collecter de son côté : vérifier ses paramètres de confidentialité.

Le stockage est une action distincte, avec sa propre confirmation. L'aperçu est conservé côté serveur (un seul par processus, jeton aléatoire à usage unique, dix minutes) : le navigateur n'envoie jamais de fabricant ou de modèle à enregistrer. Seules les correspondances exactes MAC + IP avec les découvertes locales actuelles, dans `allowed_subnets`, sont conservées. Aucun appareil n'est créé, fusionné ou approuvé, et ni l'alias ni le statut connu ne changent. Les requêtes SQL sont paramétrées et les textes fournisseur sont échappés à l'affichage.

Ces données sont des déclarations du fournisseur, non vérifiées indépendamment : une MAC peut être usurpée et une identification enregistrée est historique, pas une preuve de présence actuelle. Les rapports déjà stockés restent lisibles si l'intégration est désactivée, selon la politique d'accès du dashboard (lecture locale sans jeton possible sur loopback). Limite connue : l'aperçu vit en mémoire d'un seul processus, sans cache partagé entre plusieurs workers. Voir [FING_STORAGE_DASHBOARD.md](FING_STORAGE_DASHBOARD.md) et [FING_DEVICE_DETAILS.md](FING_DEVICE_DETAILS.md). Pas de validation avec un Fing réel ni sur matériel.
