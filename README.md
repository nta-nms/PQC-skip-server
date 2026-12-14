# Serveur SKIP (Key Provider) pour Cisco IOS-XE

Implémente `draft-singh-skip-00` (successeur de `draft-cisco-skip`, Internet-Draft expiré, non standardisé) :
`/capabilities`, `/key`, `/key/{keyId}`, `/entropy`. Python 3.13, bibliothèque standard uniquement.

## Modes

| backend | Architecture | Usage |
|---|---|---|
| `hub` (défaut du compose) | Un serveur central pour N routeurs. `localSystemID` = identité PSK du routeur. Une clé n'est lisible que par son destinataire | Labo / POC multi-routeurs. **Pas de QKD** : les clés viennent d'un générateur logiciel et circulent en TLS-PSK avec échange DHE classique en TLS 1.2 |
| `sync` | Un serveur par site, N pairs, réplication mTLS | Labo. Pas de QKD |
| `etsi014` | Un serveur par site relié à un KME QKD, N pairs | Intégration QKD |

Le mode `hub` est un point unique de panne : clés en RAM, pas de haute disponibilité.

## Démarrage du labo

Voir [TESTER.md](TESTER.md).

## Console web

Le logo du bandeau est le fichier `logo.png` (200 × 196 px, intégré à la page) : remplacez-le puis reconstruisez l'image (`docker compose up -d --build`).

État, compteurs, journal, test de la liaison vers les pairs, ajout et suppression des PSK des routeurs.

Le graphe « Relations entre routeurs » se met à jour toutes les 3 s. Chaque relation entre deux routeurs
porte une pastille **I** (initiateur : a demandé la clé) et **R** (répondeur : l'a récupérée avec le keyId).
Trait vert : clé récupérée par le répondeur ; orange : en attente ; rouge : jamais récupérée (expirée,
souvent un tunnel qui n'a pas abouti) ; trait animé : échange de moins de 15 s. Si les deux routeurs ont
déjà joué les deux rôles, les deux pastilles figurent (la plus récente en plein). Au-delà de 20 relations,
cliquez sur un routeur pour voir ses relations et leurs pastilles. Les routeurs se déplacent à la souris (glisser-déposer) : les flèches et les pastilles
suivent en direct. La disposition est mémorisée dans le navigateur de chaque utilisateur (pas sur le
serveur), séparément pour moins de 13 routeurs et pour 13 et plus ; le bouton « Réorganiser
automatiquement » remet les routeurs en cercle. Un clic sans déplacement isole les relations du routeur.
L'historique des échanges est en mémoire : il est
remis à zéro au redémarrage du serveur. Dans les modes `sync` et `etsi014`, un serveur ne voit qu'un côté de
l'échange et ne peut pas dire si le répondeur a récupéré la clé (traits gris).
Elle n'affiche jamais les clés SKIP. Par défaut elle est joignable depuis n'importe quelle adresse (`GUI_BIND=0.0.0.0`) : protégez-la par un pare-feu ; mettez `GUI_BIND=127.0.0.1` dans `.env` pour la limiter à l'hôte (tunnel SSH à distance).
Sans bloc `admin` dans `config.json`, elle est désactivée.

## Un serveur par site (`sync`, `etsi014`)

Chaque serveur a son `config.json`, un `local_system_id` et la liste `peers` de tous les autres sites.
En `sync` : bloc `sync_tls` (certificats de votre PKI, CN = `local_system_id`) et port 8444 ouvert aux seuls pairs.

## Backend QKD (ETSI 014)

`config.json` de chaque site (certificats fournis par le fournisseur du KME) :

```json
{
  "local_system_id": "kp-a",
  "backend": "etsi014",
  "psk_file": "/data/state/psk.txt",
  "admin": { "password_file": "/data/admin.hash", "cert": "/data/kp.crt", "key": "/data/kp.key" },
  "kme": { "url": "https://kme-a.example", "cert": "/data/sae.crt",
           "key": "/data/sae.key", "ca": "/data/kme-ca.crt" },
  "peers": { "kp-b": { "sae_id": "ID_SAE_DU_SITE_B" } }
}
```

Côté B, `peers.kp-a.sae_id` est l'ID SAE du site A. Le `keyId` SKIP est le `key_ID` UUID du KME sans tirets.
Le KME doit accepter la taille demandée (256 bits par défaut).

## Configuration IOS-XE

Voir [TESTER.md](TESTER.md) ; `docker compose run --rm info` génère le bloc de chaque routeur.

## Dépannage

- `connexion rejetée (... no shared cipher)` : capturer le ClientHello et ajuster `tls12_ciphers` dans `config.json`.
- Échec du handshake : l'identité et la PSK de `psk.txt` doivent correspondre à `psk id ... key 0 ...`.
- `remoteSystemID inconnu` : le `local_system_id` d'un KP doit figurer dans les `peers` de l'autre.
- Le routeur répondeur n'utilise que le premier bloc `crypto skip-client` de sa configuration.

## Sécurité et limites

- Clés en RAM, usage unique, expiration 300 s (`key_ttl_seconds`). Un redémarrage les efface.
- L'effacement mémoire est au mieux : Python ne garantit pas la destruction de toutes les copies.
- En `sync` et `etsi014`, toute PSK du fichier donne accès à tous les pairs de ce KP.
- Pas de haute disponibilité, de limitation de débit, de rotation des PSK, ni de certification.
- Authentification par certificat côté routeur non implémentée (PSK uniquement).
- Placer les KP sur un réseau de management isolé.

## Tests

`python3 -m unittest -v test_skip` (Python 3.13+).
