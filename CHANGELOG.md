# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Versionnage sémantique.

## [Non publié]

### Ajouté
- Suivi intégré au dashboard : temps de réponse mesurés à la fin de chaque scan, puis toutes les 5 minutes tant que `serve` tourne, uniquement sur le dernier réseau scanné. Liste mise à jour sans recharger, pause depuis **Réseau**, réglages `monitor.follow_network` et `monitor.interval_seconds`. Aucune migration. L'historique grandit d'environ 100 Mo par mois pour 70 appareils : voir `prune-history`.
- Vue **Carte** sur la page Appareils : la box, les types et leurs appareils, avec les mêmes filtres et fiches que la liste. Les traits rangent les appareils, ils ne montrent pas le câblage.
- Application locale sans écran de connexion : sur `127.0.0.1`, pages, scan et modifications sont accessibles directement, même si `NETTRACKER_API_TOKEN` est défini. Le jeton reste exigé hors loopback ou avec `api.require_login = true` (proxy). Les noms d'hôte non locaux sont refusés.
- Scan sans accès à la box : détection automatique du réseau privé, recherche des appareils même s'ils ignorent les pings, puis lecture des noms, marques, modèles et services annoncés (mDNS, UPnP, WS-Discovery, NetBIOS, DNS de la box). Page **Réseau** du dashboard et commande `nettracker discover`. Aucune plage à configurer ni confirmation : `allowed_subnets` devient facultatif et le suivi par ping utilise aussi le réseau détecté. Migrations V5 et V6 : sauvegarder la base puis lancer `nettracker init-db`. Voir [NETWORK_SCAN.md](docs/NETWORK_SCAN.md).
- Interface du dashboard refaite : liste avec bandes de réponse sur 24 h, recherche, filtres, tri, fiche en panneau latéral modifiable, graphique lisible au survol et au clavier, événements groupés par jour. Script, styles et polices servis localement, CSP sans code en ligne, pages utilisables sans JavaScript. Voir [DASHBOARD_INTERFACE.md](docs/DASHBOARD_INTERFACE.md).
- M4 (lot 3) : notifier Discord (webhook). `NETTRACKER_DISCORD_WEBHOOK_URL` dans `.env` (validée : https, hôtes Discord uniquement, jamais affichée), section `[alerts.discord]` (`timeout_seconds`), utilisé par `process-alerts` quand `alerts.dry_run=false`. Messages sans mentions, tronqués à 2000 caractères ; en cas d'échec seul le type d'erreur ou le code HTTP est conservé. `check-config` indique si le webhook est défini. Telegram et e-mail restent à faire. Non testé contre un vrai webhook.
- M5 (lot 1) : tableau de bord web local **en lecture seule** (`nettracker serve`) : liste des appareils avec bloc santé du collecteur, fiche d'un appareil, événements récents avec statut des alertes. Écoute sur 127.0.0.1 par défaut ; avec un jeton, toutes les pages l'exigent (Bearer ou cookie `HttpOnly` / `SameSite=Strict` via `/login`), comparaison en temps constant. Connexion SQLite `query_only`, CSP stricte, échappement HTML, pas de `/docs`. Aucune migration, aucun JavaScript.
- M4 (lot 2) : une alerte `offline` n'est examinée qu'après `alerts.offline_after_minutes` (5, 0 = immédiat) et est annulée (`suppressed`, `recovered`) si un `online` plus récent existe pour le même appareil. Détection de latence soutenue : `process-alerts` crée un événement `latency_high` quand la moyenne des 3 derniers pings ayant répondu dépasse `alerts.latency_high_ms` (200), une seule fois par épisode. Aucune migration, aucun accès réseau.
- M4 (lot 1) : moteur d'alertes sans envoi réseau. Commande `process-alerts` : enregistre une ligne `notifications` par événement alertable (`new_device`, `collector_stale`, `offline`, `latency_high`, `merge_suggested`), en `dry_run` par défaut, avec anti-spam par type et appareil (`alerts.cooldown_minutes`, 30) et limite par exécution (`alerts.max_events_per_run`, 200). `to_confirm` et `online` n'alertent pas. Le mode réel exige des notifiers (pas encore livrés).
- M3 : commande `health-check` : dernier scan réussi, ancienneté, problèmes récents ; code de sortie 3 si le collecteur est périmé. Enregistre un événement `collector_stale` une seule fois par panne (réarmé par un scan réussi), sans notification ni migration. Section `[health]` (`stale_after_minutes`, défaut 15).
- M3 : commande `prune-history` : aperçu en lecture seule par défaut ; suppression réelle seulement avec `retention.enabled=true` **et** `--apply`. Seuls les échantillons ping sont supprimés (lots bornés, une transaction par lot) ; appareils, observations de découverte, états, événements et notifications ne sont jamais touchés.
- M3 : section de configuration `[retention]` validée (`enabled`, `keep_days`, `batch_size`, `max_batches`), désactivée par défaut ; résumé affiché par `check-config`.
- M3 : cycle ICMP explicite `monitor-once` (double opt-in `monitor.enabled` + `--enable-monitoring`) et migration SQLite V2 additive (`sightings.source`, `monitor_state`).
- M2 : découverte passive (cache de voisins), ARP actif explicitement autorisé, repli nmap optionnel, fabricants OUI locaux, DNS inverse et mDNS ciblé en opt-in, liste blanche `known_devices`, suggestions prudentes pour MAC aléatoires.
- M1 : configuration TOML validée (`allowed_subnets` limité aux plages privées RFC 1918 de préfixe /16 ou plus long, API sur loopback sauf jeton), surcharge par variables d'environnement et `.env`.
- M1 : schéma SQLite v1 versionné avec migrations transactionnelles (`src/nettracker/db/migrations.py`, identique au schéma de `docs/ARCHITECTURE.md`).
- M1 : couche repository typée et idempotente (appareils, scans, observations, événements, notifications), horodatages UTC obligatoires, MAC normalisées.
- M1 : CLI `nettracker` avec `--help`, `--version`, `check-config` et `init-db`.
- M1 : `config.example.toml`.
- M0 : structure du dépôt, outillage qualité (ruff, mypy, pytest, bandit, pip-audit, gitleaks), CI Linux et Windows, documentation d'architecture, de sécurité et de test.

### Corrigé
- Après une mise à jour, le dashboard ne reste plus bloqué sur « base de données non prête » : `serve` et les autres commandes copient l'ancienne base (`.bak`) puis la mettent à jour. Une base plus récente que le programme est refusée au démarrage, avec un message clair.
- Ping sous Windows en français : « Délai d'attente dépassé » et « Impossible de joindre l'hôte » sont reconnus comme une absence de réponse, même quand la console altère les accents.

### Modifié
- Dashboard : `Referrer-Policy` passe de `no-referrer` à `same-origin`, car Chromium envoyait `Origin: null` et la connexion par formulaire était refusée (403).
- CI : permission `pull-requests: read` pour gitleaks et mise à jour de `setuptools` avant `pip-audit`.
