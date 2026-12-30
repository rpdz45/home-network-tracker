# Home Network Tracker

Outil local de suivi du réseau domestique : découverte des appareils, mesures ICMP, événements et dashboard FastAPI/Jinja2. Les données sont stockées sur ta machine dans SQLite, sans télémétrie.

## État du projet

Disponibles : détection du réseau et identification des appareils sans accès à la box, configuration validée, découverte passive, ARP actif explicitement autorisé, repli nmap optionnel et borné, fabricants OUI locaux, DNS inverse/mDNS optionnels, suggestions pour MAC aléatoires, liste known_devices, monitor-once, boucle ICMP manuelle avec rafraîchissement passif et rétentions optionnels, rétention de l’historique, santé du collecteur et traitement des alertes en dry-run.

Le dashboard M5 est disponible : liste et fiche des appareils, événements, santé du collecteur, alias/type, marquage comme connu et historique ICMP 24 h / 7 jours. Les graphiques agrègent les sondes de la fenêtre en 96 créneaux, sans dépendre des 25 observations du tableau. Une identification Fing optionnelle est aussi disponible : lecture explicite de l’API locale, stockage local après confirmation et affichage historique sur la fiche appareil.

Restent notamment à livrer ou valider : démarrage et reprise automatiques en service, notifiers Telegram et e-mail (Discord est disponible, voir [docs/M4_ALERTS.md](docs/M4_ALERTS.md), non testé contre un vrai webhook), règles avancées, déploiement M6 et tests sur matériel réel. Le ratio réponses/sondes n’est pas un uptime temporel ; les créneaux sans mesure restent inconnus. La feuille de route de [AGENTS.md](AGENTS.md) reste la référence : les jalons complets ne sont pas déclarés terminés par cette liste.

## Avertissement et prérequis

Ne scanne que tes propres réseaux. Aucun usage sur un réseau professionnel sans accord écrit du service IT. Voir [SECURITY.md](docs/SECURITY.md).

Python 3.11 ou plus. Le mode passif ne demande pas de privilèges. ARP brut : Npcap/droits administrateur sous Windows, root ou CAP_NET_RAW sous Linux/Raspberry Pi OS ; isoler ces privilèges du dashboard. Le binaire nmap est facultatif et doit être installé dans le PATH si son repli est explicitement activé.

## Installation de développement

Linux / Raspberry Pi OS / macOS :

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
pre-commit install
```

Windows (PowerShell) :

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
pre-commit install
```

Service, Docker et tâche planifiée : jalon M6, pas encore fournis par ces commandes.

## Configuration et démarrage du dashboard

1. Copier config.example.toml vers config.toml. Le réseau est détecté automatiquement. allowed_subnets est facultatif et impose une autre plage privée (RFC 1918, préfixe /16 ou plus long) au suivi et aux commandes avancées.
2. Copier .env.example vers .env pour les secrets. config.toml et .env sont ignorés par Git ; ne jamais committer un jeton réel.
3. Valider, initialiser la base puis démarrer :

```bash
nettracker check-config --config config.toml
nettracker init-db --config config.toml
nettracker serve --config config.toml
```

Le dashboard écoute par défaut sur http://127.0.0.1:8080. Ouvrir une page ne lance ni découverte ni ping. La page Réseau permet de lancer un scan. Ensuite, tant que serve tourne, les appareils trouvés sont mesurés par ping toutes les 5 minutes et la liste se met à jour seule. Ce suivi se met en pause depuis la page Réseau et se désactive avec monitor.follow_network = false.

Sur cet ordinateur, l’application s’ouvre sans connexion et toutes les actions sont disponibles, même si un jeton existe dans .env. Un jeton long et aléatoire (NETTRACKER_API_TOKEN dans .env) et une connexion ne sont exigés que si host n’est pas une adresse loopback, ou avec require_login = true, à activer derrière un proxy. HTTP reste en clair : réseau de confiance seulement ou proxy TLS géré par le propriétaire.

Le fichier de configuration se choisit avec --config ou NETTRACKER_CONFIG. Pour le jeton, le chemin de base et le niveau de log : environnement, puis .env, puis config.toml. Défauts prudents : découverte passive, suivi limité au dernier réseau scanné, alertes dry-run, API sur loopback.

## Appareils et historique

La fiche permet de modifier alias/type et d’approuver un appareil inconnu. Un alias vide retombe sur le nom d’hôte puis la MAC. Les appareils fusionnés ne sont pas modifiables ; les ignorés ne sont pas approuvés implicitement. Les événements historiques restent présents. Aucun bouton de révocation du statut connu n’est livré dans ce lot.

known_devices = [] se configure à la racine de config.toml, avant [scan]. Les MAC sont normalisées ; doublons, multicast, broadcast et MAC nulle sont refusés. La liste ne lance aucun scan et ne précrée aucun appareil. Retirer une MAC ne révoque pas son statut persisté. Une MAC peut être usurpée : connu est un classement manuel, pas une authentification.

Identifications Fing (optionnelles) : désactivées par défaut. Avec NETTRACKER_FING_ENABLED=true et une clé NETTRACKER_FING_API_KEY côté serveur, la page /identification/fing lit l’API locale de Fing après confirmation, puis peut conserver dans SQLite les correspondances exactes MAC + IP après une seconde confirmation. La fiche appareil affiche ensuite ces déclarations, datées et non vérifiées, séparément de l’alias et du fabricant réseau. Le stockage exige le schéma V3 : sauvegarder la base puis lancer nettracker init-db. Voir [FING_STORAGE_DASHBOARD.md](docs/FING_STORAGE_DASHBOARD.md) et [FING_DEVICE_DETAILS.md](docs/FING_DEVICE_DETAILS.md).

Les fenêtres 24 h / 7 jours utilisent des créneaux de 15 / 105 minutes. Les dates sont en UTC, fin exclue et tronquée à la seconde. Les barres indiquent les moyennes de latence des réponses ; le tableau dépliable fournit aussi les maxima et les nombres de sondes. Aucun remplissage des périodes vides ni interpolation. Une non-réponse ICMP ne prouve pas une déconnexion. Voir [M5_DASHBOARD.md](docs/M5_DASHBOARD.md) et [M5_HISTORY_CHARTS.md](docs/M5_HISTORY_CHARTS.md).

## Collecte et commandes

```bash
nettracker --help
nettracker --version
nettracker check-config [--config CHEMIN]
nettracker init-db [--config CHEMIN]
nettracker serve [--config CHEMIN]
nettracker discover [--config CHEMIN] [--detect-only]
nettracker scan-once [--config CHEMIN] [--resolve-names] [--resolve-mdns] [--oui-file CHEMIN]
nettracker monitor-once [--config CHEMIN] --device-id ID [--device-id ID] --enable-monitoring
nettracker prune-history [--config CHEMIN] [--apply]
nettracker prune-discovery [--config CHEMIN] [--apply]
nettracker health-check [--config CHEMIN]
nettracker process-alerts [--config CHEMIN]
```

La boucle périodique est une entrée de module distincte : `python -m nettracker.monitor.loop --help`, pas une sous-commande `nettracker monitor-loop`.

init-db est relançable et applique les migrations. serve le fait aussi au démarrage. Avant une mise à jour, l’ancienne base est copiée à côté, avec l’extension .bak. Sauvegarder la base avant une suppression réelle.

### Découverte et noms

discover détecte le réseau privé de l’ordinateur, puis trouve et identifie les appareils, sans rien demander. Aucun compte sur la box, aucun droit administrateur. Voir [NETWORK_SCAN.md](docs/NETWORK_SCAN.md).

scan-once lit le cache de voisins par défaut. ARP actif exige scan.mode="active", --enable-active et --target dans le réseau détecté ou allowed_subnets. Le repli nmap exige aussi scan.nmap_fallback=true, ne s’active qu’après échec de l’ARP brut et reste borné. Voir [M2_PASSIVE.md](docs/M2_PASSIVE.md).

La résolution DNS inverse reste désactivée sans --resolve-names ; elle peut contacter un résolveur hors LAN. mDNS exige scan.mdns_enabled=true et --resolve-mdns ; mdns_timeout_seconds vaut 1 seconde par défaut (0,1 à 5 secondes). Une seule requête PTR unicast UDP/5353 par IPv4 observée et autorisée, sans découverte de services, multicast ou IPv6. Ce cycle est actif, même après repli vers le cache système. Aucun privilège brut n’est nécessaire pour ce socket UDP ; le pare-feu peut le bloquer.

Avec --resolve-mdns et --resolve-names, mDNS précède le DNS inverse en l’absence de nom. Les noms .local retenus restent des indices non authentifiés, sans confiance ou fusion automatique. Les équipements multicast-only peuvent être manqués ; le délai cumulé dépend du nombre d’IP. Voir [MDNS.md](docs/MDNS.md).

### Mesures ICMP

monitor-once exige monitor.enabled=true et --enable-monitoring, uniquement pour les appareils explicitement sélectionnés, récemment découverts et dans le périmètre autorisé. Les latences, pertes et transitions restent locales. Voir [M3_MONITORING.md](docs/M3_MONITORING.md).

La boucle `python -m nettracker.monitor.loop` répète ce suivi sur les IDs choisis. Un cycle par défaut ; `--cycles N` pour un essai borné ou `--continuous` pour rester au premier plan, sans reprise automatique après erreur ou redémarrage. `--refresh-passive` renouvelle seulement les observations des appareils sélectionnés depuis le cache local, avec `scan.mode="passive"`. Sans cette option, une découverte périmée continue de bloquer le suivi. Un cache relu ne prouve ni présence récente ni identité MAC.

Ces commandes peuvent envoyer de vrais pings : `alerts.dry_run` ne les rend pas fictifs. Le guide [M3_MONITOR_LOOP.md](docs/M3_MONITOR_LOOP.md) détaille les prérequis, un exemple Windows borné, l'arrêt et les limites. Le dashboard reste un processus séparé ; aucun service système ni tâche planifiée n'est installé par la boucle.

### Rétention

prune-history ne supprime que les anciens échantillons source=ping, jamais les appareils, découvertes, événements ou notifications. Aperçu par défaut ; suppression réelle uniquement avec retention.enabled=true et --apply. Paramètres : keep_days=30 (1 à 3650), batch_size=500 (1 à 5000), max_batches=100 (1 à 1000). Au plus batch_size × max_batches lignes par exécution ; relancer si nécessaire. Cette commande autonome ne se planifie pas elle-même.

`prune-discovery` propose un aperçu séparé. La suppression exige `discovery_retention.enabled=true` et `--apply`, indépendamment des pings. La dernière découverte de chaque appareil et les scans protégés sont conservés. Voir [M3_DISCOVERY_PRUNE_CLI.md](docs/M3_DISCOVERY_PRUNE_CLI.md).

Dans la boucle uniquement, `--prune-ping` et `--prune-discovery` activent les politiques correspondantes après des cycles réussis, chacune exigeant aussi sa propre autorisation de configuration. Cadences indépendantes de 100 cycles par défaut, réglées par `--prune-every-cycles` et `--discovery-prune-every-cycles`. Un seul lot par passage pour les pings ; un lot d'observations puis un lot de scans pour la découverte, même si `max_batches` est supérieur à un en configuration. Ces suppressions sont globales à la base, pas limitées aux IDs suivis. Vérifier les aperçus et sauvegarder avant activation. Aucune taille maximale de toute la base n'est garantie. Voir [M3_LOOP_PING_RETENTION.md](docs/M3_LOOP_PING_RETENTION.md) et [M3_LOOP_DISCOVERY_RETENTION.md](docs/M3_LOOP_DISCOVERY_RETENTION.md).

### Santé et alertes

health-check indique le dernier scan réussi et les erreurs récentes. Au-delà de health.stale_after_minutes (15 par défaut), collector_stale est enregistré une fois par panne et le code de sortie vaut 3. La commande ne tourne pas seule et n’envoie rien. Voir [M3_HEALTH.md](docs/M3_HEALTH.md).

process-alerts traite les événements enregistrés avec anti-spam par type/appareil (alerts.cooldown_minutes=30 par défaut). Le statut to_confirm des MAC privées ne déclenche pas d’alerte. Aucun notifier n’est encore livré : dry-run enregistre des notifications locales sans envoi, et le mode réel est refusé. Voir [M4_ALERTS.md](docs/M4_ALERTS.md).

## Qualité et limites de validation

```bash
ruff check .
ruff format --check .
mypy
pytest --cov
bandit -r src
pip-audit
```

La CI vérifie la qualité sur Linux et Windows et recherche les secrets avec gitleaks. Une CI verte ne remplace pas les essais sur matériel réel. Aucun test du projet ne doit envoyer de paquets réels ; les tests HTTP utilisent un client en processus, une horloge fixe et des données de test, sans navigateur réseau.

Les essais navigateur/mobile, de charge, d’endurance réelle et sur le LAN doivent être documentés séparément avec leurs résultats effectifs. Les diagnostics de ressources synthétiques ne mesurent pas le RSS et ne démontrent pas une absence générale de fuite mémoire. Le jalon M3 complet reste ouvert.

## Documentation

- [ARCHITECTURE.md](docs/ARCHITECTURE.md), [SECURITY.md](docs/SECURITY.md), [TESTING.md](docs/TESTING.md)
- [NETWORK_SCAN.md](docs/NETWORK_SCAN.md), [M2_PASSIVE.md](docs/M2_PASSIVE.md), [MDNS.md](docs/MDNS.md)
- [M3_MONITORING.md](docs/M3_MONITORING.md), [M3_HEALTH.md](docs/M3_HEALTH.md)
- [M3_MONITOR_LOOP.md](docs/M3_MONITOR_LOOP.md), [M3_PASSIVE_REFRESH.md](docs/M3_PASSIVE_REFRESH.md)
- [M3_LOOP_PING_RETENTION.md](docs/M3_LOOP_PING_RETENTION.md), [M3_LOOP_DISCOVERY_RETENTION.md](docs/M3_LOOP_DISCOVERY_RETENTION.md)
- [M4_ALERTS.md](docs/M4_ALERTS.md)
- [M5_DASHBOARD.md](docs/M5_DASHBOARD.md), [DASHBOARD_INTERFACE.md](docs/DASHBOARD_INTERFACE.md), [M5_DEVICE_EDITS.md](docs/M5_DEVICE_EDITS.md), [M5_HISTORY_CHARTS.md](docs/M5_HISTORY_CHARTS.md)
- [FING_STORAGE_DASHBOARD.md](docs/FING_STORAGE_DASHBOARD.md), [FING_DEVICE_DETAILS.md](docs/FING_DEVICE_DETAILS.md)
- [AGENTS.md](AGENTS.md) : feuille de route et règles de contribution

## Licence

MIT, voir [LICENSE](LICENSE).
