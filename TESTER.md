# Tester le serveur SKIP (N routeurs)

Prérequis : Docker avec Compose v2 et un accès à Docker Hub. Si vous aviez lancé la version
précédente : `docker compose down -v --remove-orphans` depuis son dossier.

```sh
cp .env.example .env                 # lister les routeurs dans ROUTERS
docker compose up -d --build
docker compose run --rm test         # identités + maillage complet entre tous les routeurs
docker compose run --rm info         # mot de passe de la console et config de chaque routeur
```

Console : `https://<IP_de_l_hôte>:8081` depuis n'importe quel poste (utilisateur `admin`, certificat auto-signé à accepter). Ajouter ou révoquer un routeur y prend effet
immédiatement. `ROUTERS` n'est lu qu'à la première initialisation.

## Catalyst SD-WAN

Prérequis d'après la documentation Cisco : IOS XE SD-WAN et SD-WAN Manager 26.2.1 minimum,
**IPsec Keying Method = IKEv2** (System Profile > Fabric Security ; le changement impose un reload),
Post quantum encryption = PPK. PPK dynamique : Catalyst 8000, ISR 1000, Secure Routers 8000
(la procédure via SD-WAN Manager est documentée pour les Secure Routers 8000 uniquement).
Ouvrir aussi UDP 12346-12445. Avec le keying SD-WAN classique (sans IKEv2), SKIP n'est pas utilisé.

Champs à saisir par routeur : service VPN, IP et port du serveur, TLS PSK ID, TLS PSK key.
Dans le Manager, **TLS psk id** peut être une variable propre à chaque routeur (ex. `{{psk_id}}`, valeur =
nom du routeur dans la console), mais **TLS psk key** n'accepte qu'une valeur globale. Le serveur est donc
livré en `PSK_MODE=shared` : tous les routeurs utilisent la même clé, le serveur les distingue par leur identité.
**Compromis** : l'identité n'est plus authentifiée individuellement. Un routeur compromis (ou toute personne
qui connaît la clé) peut se faire passer pour un autre et récupérer les clés qui lui sont destinées.
Compensez en n'autorisant l'accès au port SKIP que depuis les adresses des routeurs, et en n'attribuant
aucune identité inutile. Pour une clé par routeur, utilisez `PSK_MODE=per-router` avec une configuration CLI.

Commencer par **deux routeurs pilotes** : `required` empêche tout tunnel sans PPK, donc un routeur non
configuré ou un serveur injoignable coupe les tunnels. Pour une migration progressive, retirer `required`
(les tunnels peuvent alors monter sans protection PPK).

Vérifier : `show crypto ikev2 sa detailed` et `show crypto ikev2 sdwan session detail`.

## DMVPN / FlexVPN (hors SD-WAN)

Laisser `SERVICE_VPN` vide, reprendre le bloc `crypto skip-client`, et placer `ppk dynamic SKIP-KP`
dans le keyring de votre profil IKEv2 (au lieu des noms `sdwan-*`).
