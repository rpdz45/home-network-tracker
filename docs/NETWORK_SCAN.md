# Scanner et identifier sans accès à la box

Cette fonction détecte le réseau auquel l'ordinateur est relié, trouve ses
appareils et lit ce qu'ils annoncent. Elle ne demande ni compte sur la box, ni
droits administrateur, ni Npcap.

## Utilisation

Sauvegarder la base, puis la mettre à jour une fois :

```powershell
Copy-Item .\nettracker.db .\nettracker.db.bak
.\.venv\Scripts\nettracker.exe init-db --config config.toml
```

Adapter le nom du fichier si `database_path` a été modifié.

Depuis le tableau de bord : ouvrir **Réseau**, puis lancer le scan. Il faut être
connecté avec le jeton `NETTRACKER_API_TOKEN`.

Depuis un terminal :

```powershell
.\.venv\Scripts\nettracker.exe discover --config config.toml --detect-only
.\.venv\Scripts\nettracker.exe discover --config config.toml
```

`--detect-only` affiche le réseau et s'arrête. Un scan dure environ 20 secondes.

## Réseau automatique

Il n'y a ni plage à saisir ni confirmation à donner. À chaque scan, l'outil relit le
réseau auquel l'ordinateur est relié et le parcourt, même s'il a changé depuis la
fois précédente. `discover` et le bouton **Scanner ce réseau** partent aussitôt : sur
un réseau qui n'est pas le tien, ne les lance pas. `--detect-only` permet de vérifier.

Le suivi par ping, `scan-once`, ARP brut et nmap utilisent aussi le réseau détecté si
`allowed_subnets` est absent de `config.toml`. Si la ligne est présente, elle reste
prioritaire pour eux ; la retirer pour suivre le réseau détecté. `serve` et la boucle
de suivi lisent ce réglage au démarrage : les redémarrer après un changement de réseau.

## Ce qui est envoyé

| Étape | Envoi | Résultat |
|---|---|---|
| Recherche | Un datagramme UDP vide vers le port 9 de chaque adresse, deux passages | Adresses IP et MAC, lues dans le cache du système |
| mDNS | Questions au groupe `224.0.0.251` | Noms, modèles, services, type |
| UPnP | Recherche au groupe `239.255.255.250`, puis lecture de la fiche de l'appareil | Nom, marque, modèle |
| WS-Discovery | Recherche au même groupe | Caméras ONVIF, imprimantes, PC Windows |
| NetBIOS | Une question par appareil trouvé | Nom des PC Windows et serveurs Samba |
| DNS inverse | Questions à la passerelle seulement | Noms appris par la box |
| Fabricant | Rien | Début de la MAC, liste IEEE locale ou liste fournie avec Scapy |

L'appareil doit répondre à la résolution d'adresse même quand son pare-feu bloque
les pings. C'est ce qui permet de le trouver.

## Garde-fous

- Plages privées RFC 1918 uniquement ; VPN et tunnels sont écartés.
- 256 adresses au plus. Un réseau plus grand est parcouru autour de ce PC.
- Aucun port scanné, aucun mot de passe essayé, aucune requête vers Internet.
- Une fiche UPnP n'est lue que chez l'appareil qui a répondu : HTTP local, sans
  redirection, 256 Kio au plus, XML sans entités.
- Les réponses extérieures au réseau sont ignorées ; les appareils classés
  « ignoré » ne sont pas interrogés.
- Ouvrir la page **Réseau** ne lit que la table de routage et le cache du système.
- Le lancement web exige une session et un jeton CSRF. Un seul scan à la fois.

## Lire le résultat

Tout ce qu'un appareil annonce est une déclaration non vérifiée. Elle est gardée
avec sa source et sa date, et ne remplace ni le nom ni le type choisis. L'ordre
d'affichage du nom est : nom personnalisé, nom annoncé, nom réseau, Fing.

## Limites

- Un appareil en veille, sur le Wi-Fi invité, un autre VLAN ou isolé par la box
  peut manquer. Un second scan complète la liste.
- Beaucoup d'appareils n'annoncent aucun modèle. Une adresse MAC privée ne permet
  pas de connaître le fabricant.
- Le pare-feu de Windows peut bloquer certaines réponses.
- IPv6 seul, SNMP et bannières HTTP ne sont pas pris en charge.
- Une absence dans un scan ne prouve pas une déconnexion.

## Vérification

Essai complet sur un réseau Linux isolé et simulé de huit machines, dont une qui
ignore les pings : huit trouvées, sept avec des détails. Les tests automatiques
utilisent des réponses inventées et n'envoient rien. La CI vérifie aussi la
lecture de la table de routage sous Windows et Linux. Aucun essai n'a été fait
sur le réseau du propriétaire ni un scan complet sous Windows.
