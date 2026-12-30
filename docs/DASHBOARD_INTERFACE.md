# Interface du dashboard

## Principes

- La couleur signale une exception ou un état mesuré ; elle ne décore pas.
- Ouvrir une page ne lance ni scan ni ping. Seul le bouton de la page **Réseau**
  lance un scan, qui active le suivi des temps de réponse sur ce réseau, voir
  [NETWORK_SCAN.md](NETWORK_SCAN.md).
- Une ligne sous le titre dit ce que fait le suivi. La liste se met à jour seule après
  chaque mesure, sans perdre la recherche, les filtres ni la fiche ouverte.
- Une découverte n'est pas une présence, et une absence de réponse au ping
  n'est pas une déconnexion. « Reconnu » est un classement personnel.
- Les dates sont affichées en heure de Paris.

Références étudiées : console Tailscale, Headplane, NetAlertX, Uptime Kuma,
Gatus et le panneau « state timeline » de Grafana. Aucun code n'en est repris.

## Liste des appareils

Chaque ligne porte une bande de 24 heures en 96 créneaux de 15 minutes :

| Tracé | Signification |
|---|---|
| Barre verte haute | Toutes les mesures du créneau ont reçu une réponse |
| Barre verte sur trait rouge | Réponses partielles |
| Trait rouge bas | Aucune réponse aux mesures du créneau |
| Vide | Aucune mesure |

Survoler une bande place un repère à la même heure sur toutes les lignes.

La recherche porte sur le nom, l'adresse et le fabricant. Les filtres affichent
leur nombre d'appareils et les en-têtes de colonne trient la liste. Recherche,
filtre et tri sont conservés dans l'adresse de la page.

## Carte

Le bouton **Liste / Carte** affiche les mêmes appareils autour de la box, rangés
par type. La recherche, les filtres et la fiche fonctionnent comme dans la liste,
et le choix est conservé dans l'adresse de la page (`vue=carte`). Cliquer sur un
type le replie. Survoler un appareil met son trait en évidence.

Le style du trait donne le dernier ping : plein, réponse ; tirets rouges, sans
réponse ; pointillés, non mesuré.

La box et « ce PC » viennent de la table de routage lue pendant un scan, jamais
d'une déclaration d'appareil. Sans scan, ou si plusieurs box ont été enregistrées,
la racine s'appelle « Réseau local ».

La carte n'est pas un plan de câblage. Sans accès au routeur, rien n'indique quel
appareil passe par quel câble, switch ou répéteur.

## Fiche en panneau latéral

À partir de 1320 px de large, un clic ouvre la fiche à côté de la liste. En
dessous, il ouvre la page complète. Le nom et le type se modifient dans le
panneau ; une saisie non enregistrée déclenche un avertissement avant fermeture.

## Réseau et annonces des appareils

La page **Réseau** montre le réseau détecté et suit les étapes du scan en cours.
Le panneau et la fiche affichent « Ce que l'appareil annonce » avec la source de
chaque valeur. Le type suggéré choisit l'icône tant qu'aucun type n'est
enregistré ; il n'est jamais présélectionné.

## Clavier

| Touche | Action |
|---|---|
| `/` | Aller à la recherche |
| Flèches haut et bas | Changer d'appareil dans la liste ou la carte |
| Flèches gauche et droite | Lire les créneaux de l'axe ou du graphique |
| `Échap` | Fermer le panneau |

## Fichiers et sécurité

Le style, le script et les polices sont dans `src/nettracker/web/static/` et
servis par l'application, sans CDN ni étape de compilation. `/static/` est
accessible sans jeton : ces fichiers ne contiennent aucune donnée du foyer.

La CSP refuse tout code en ligne. Un gabarit ne doit donc contenir ni attribut
`style`, ni attribut `on…`, ni balise `<style>` ou `<script>` avec du contenu.
`tests/unit/test_web_interface.py` le vérifie.

Sans JavaScript, la carte n'est pas proposée ; la liste, les fiches, l'historique et les formulaires restent
utilisables. Les animations sont coupées si le système demande de réduire les
mouvements.

Polices Hanken Grotesk et Geist Mono (SIL OFL 1.1), icônes Lucide (ISC) ; les
licences accompagnent les fichiers.

## Vérifications et limites

Parcours vérifié dans Chromium avec des données synthétiques, de 360 à 1920 px :
connexion, recherche, filtres, tri, panneau, modification, session expirée, mode
sans JavaScript et mouvements réduits. La carte a été vérifiée de 320 à 1920 px
et s'ouvre en 0,1 s environ avec 500 appareils. Ces parcours ne sont pas dans la
CI.

- Firefox, Safari et les lecteurs d'écran n'ont pas été testés.
- Aucun essai sur le réseau, la box ou le matériel du propriétaire.
- La requête des bandes prend environ 0,1 s pour 30 appareils et 1,5 s pour 500,
  avec un ping par minute, mesuré dans
  un environnement de préparation, pas sur la machine du propriétaire.
