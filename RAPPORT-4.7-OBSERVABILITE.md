# Rapport 4.7 — Observabilité et réponse à incident

Responsable : Amal Trabelsi · Branche : `feat/logs-json`

Exigence du cahier des charges : journaux structurés (identifiant de corrélation, aucune donnée
sensible) et métriques de sécurité ; au moins une attaque détectée dans la télémétrie ; un plan de
réponse rédigé et déroulé. **Vérification :** une attaque rejouée apparaît dans les journaux et
déclenche le plan de réponse.

## 1. Ce qui a été mis en place

Principe : ne modifier le code d'aucun autre lot. Les événements de sécurité sont déduits de la
route appelée et du code de réponse, une fois la réponse envoyée. Le seul fichier existant modifié
est `backend/index.ts` : 3 lignes ajoutées pour brancher le module.

| Élément | Fichier(s) | Rôle |
|---|---|---|
| Journal JSON de l'API | `backend/observability.ts` | Une ligne JSON par requête et par événement : `ts`, `level`, `service`, `event`, `request_id`, `ip`, `route`, `status`… |
| Identifiant de corrélation | `backend/observability.ts` | Chaque requête reçoit un `request_id` (repris de l'en-tête `X-Request-Id` s'il est valide, sinon généré), renvoyé au client dans `X-Request-Id` et présent dans toutes ses lignes de journal |
| Événements de sécurité | `backend/observability.ts` | `auth.login_failed` (401), `auth.login_rate_limited` (429), `auth.login_success`, `share.link_not_found` (404), `share.bad_passphrase` (401), `share.lookup_throttled` (429), `share.link_opened` (200), `share.predictable_links_rotated` |
| Métriques | `GET /metrics` (réseau interne seulement) | `docvault_auth_login_total{result}`, `docvault_share_link_access_total{result}`, `docvault_access_denied_total{status}`, `docvault_http_requests_total{method,route,status}` |
| Correction de la faille 6 | `backend/shareLinkGuard.ts` | Rotation des identifiants faibles au démarrage ; blocage (429) d'une adresse qui accumule les échecs |
| Collecte et alertes | `compose.observability.yaml`, `observability/prometheus/` | Prometheus collecte toutes les 5 s et évalue 5 règles d'alerte |
| Tableau de bord (bonus) | `observability/grafana/` | « DocVault — Sécurité », provisionné automatiquement |
| Attaques rejouées | `tests/attacks/*.sh` | Force brute, énumération de liens, série de 403 |
| Plan de réponse | `INCIDENT-RESPONSE.md` | Rôles, sources, fiches IR-00 à IR-03, modèle de journal d'incident |
| Tests | `tests/observability.test.mjs` | Caviardage, pseudonymisation, format Prometheus, garde-fou, rotation de `lnk-01` |

### Ce que les journaux ne contiennent jamais
- Mots de passe, jetons, phrases secrètes, contenu des documents : le module ne lit jamais le corps des requêtes, sauf l'adresse e-mail de connexion, qu'il pseudonymise. En garde-fou, toute clé dont le nom évoque un secret (`pass`, `token`, `secret`, `email`, `content`…) est remplacée par `[REDACTED]`.
- Identifiant de lien de partage : c'est un secret au porteur. Le journal contient la route générique (`/api/v1/documents/public/:linkId`), jamais la valeur.
- Adresse e-mail : remplacée par un pseudonyme stable `acct-<16 hex>` (empreinte SHA-256), qui permet de compter les tentatives sur un même compte.

Vérifié en local : après une force brute, une énumération et une série de 403, aucune ligne
du journal de l'API ne contient l'adresse du compte visé ni un identifiant `lnk-…`.

## 2. Failles traitées

### Faille 6 — Liens publics prévisibles
- **Emplacement :** jeu de données de `database/db.ts` (lien `lnk-01` vers `doc-101`) ; route publique `POST /api/v1/documents/public/:linkId`.
- **Cause :** les nouveaux liens utilisent 24 octets aléatoires, mais le lien d'origine `lnk-01` a un identifiant court et séquentiel. La route publique n'est pas authentifiée et ne limitait ni ne journalisait les échecs.
- **Impact :** un attaquant anonyme qui essaie `lnk-01`, `lnk-02`… obtient les métadonnées du document « Master Services Agreement & NDA - Q4 2026 » dès le premier essai, sans laisser de trace exploitable.
- **Exploitation (avant correction, sur `main`) :** `bash tests/attacks/share-enum.sh` → `lnk-01 -> HTTP 200 LIEN TROUVÉ`.
- **Correction (`backend/shareLinkGuard.ts`) :** au démarrage, tout identifiant qui n'est pas `lnk-<48 hex>` est remplacé par un identifiant aléatoire ; au-delà de 20 échecs (404 ou 401) en 5 minutes, l'adresse reçoit 429 ; chaque essai est journalisé et compté.
- **Après correction :** même script → 0 lien trouvé, 20 × 404 puis 429 ; alerte `DocVaultShareLinkEnumeration`.

### Faille 7 — Absence d'anti-force brute
- Correction du code : DV-04 (lot 1, PR #11, Hadhemi Ben Jammour) : verrouillage après 5 échecs par compte ou 20 par adresse, en 15 minutes.
- Apport de 4.7 : rendre l'attaque **visible**. Chaque échec (401) et chaque blocage (429) produit un événement et incrémente une métrique ; l'alerte `DocVaultBruteForceLogin` se déclenche, et la fiche IR-01 dit quoi faire.

## 3. Détections et choix des seuils

| Alerte | Condition | Justification | Fiche |
|---|---|---|---|
| `DocVaultBruteForceLogin` | ≥ 5 échecs de connexion en 2 min, ou ≥ 1 blocage 429 | Un utilisateur légitime se trompe 1 à 3 fois ; 5 correspond au seuil de verrouillage DV-04, donc l'alerte et le blocage coïncident | IR-01 |
| `DocVaultShareLinkEnumeration` | ≥ 10 liens inconnus en 2 min, ou ≥ 1 blocage | Un destinataire ouvre le lien qu'on lui a envoyé ; 10 liens faux en 2 minutes n'a pas d'explication légitime. Seuil inférieur au blocage (20) pour alerter avant | IR-02 |
| `DocVaultSharePassphraseGuessing` | ≥ 5 mauvaises phrases secrètes en 5 min | Même raisonnement que la connexion | IR-02 |
| `DocVaultAccessDeniedSpike` (bonus) | ≥ 10 réponses 403 en 5 min | Une interface correcte ne provoque presque jamais de 403 ; une série indique un essai d'IDOR ou d'élévation de rôle | IR-03 |
| `DocVaultBackendDown` | API muette pendant 30 s | Sans elle, l'absence d'alerte ne prouve rien | IR-00 |

Ces seuils sont faits pour un labo à un seul utilisateur. En production, ils seraient calibrés
sur le trafic réel, et les alertes envoyées à Alertmanager.

Détail technique : les compteurs sont publiés à 0 dès le démarrage. Sans cela, une rafale qui
crée la série entre deux collectes donne `increase() = 0`, et l'alerte ne se déclenche pas.

## 4. Démonstration (procédure)

```bash
# Prérequis : la pile applicative tourne (docker compose up -d)
openssl rand -base64 24 > secrets/grafana_admin_password
docker compose -f compose.yaml -f compose.observability.yaml up --build -d
# Depuis Windows : ssh -L 8080:127.0.0.1:8080 -L 9090:127.0.0.1:9090 -L 3000:127.0.0.1:3000 amal-devsecops@<ip VM>

bash tests/attacks/brute-force.sh      # alerte DocVaultBruteForceLogin
bash tests/attacks/share-enum.sh       # alerte DocVaultShareLinkEnumeration
bash tests/attacks/access-denied.sh    # alerte DocVaultAccessDeniedSpike (bonus)
```
Puis dérouler IR-01 et IR-02 (`INCIDENT-RESPONSE.md`) et remplir le journal d'incident.

Preuves à joindre (dossier `preuves/`, non commité) :
- `4.7-journaux-json.png` : lignes `auth.login_failed` et `share.link_not_found` (`docker compose logs backend`) ;
- `4.7-correlation.png` : l'en-tête `X-Request-Id` d'une réponse et les lignes de journal qui portent ce `request_id` ;
- `4.7-alertes-prometheus.png` : alertes en état *firing* sur `/alerts` ;
- `4.7-grafana.png` : tableau de bord pendant l'attaque ;
- `4.7-enum-avant.txt` / `4.7-enum-apres.txt` : sortie de `share-enum.sh` sur `main`, puis sur la branche ;
- `4.7-journal-incident.md` : le journal d'incident rempli.

## 5. Ce que ces contrôles ne prouvent pas (réflexion critique)

- **Événements déduits du code de réponse.** Pour ne pas modifier le code des autres lots, un 401 sur `/auth/login` est compté comme un échec de connexion sans connaître sa cause exacte (compte inconnu ou mauvais mot de passe). C'est suffisant pour détecter une rafale, pas pour un diagnostic fin.
- **Adresse source peu fiable dans le labo.** Derrière NGINX dans Docker, toutes les requêtes viennent de la passerelle du réseau (limite déjà relevée pour DV-11). Le garde-fou et le verrouillage par adresse s'appliquent donc à tout le monde à la fois. Sur Kubernetes, il faudra préserver l'adresse cliente.
- **Garde-fou en mémoire.** Il est perdu au redémarrage et ne serait pas partagé entre plusieurs réplicas. Une attaque répartie sur de nombreuses adresses passe sous le seuil par adresse ; l'alerte globale la voit, le blocage non.
- **Journaux NGINX hors périmètre.** Le journal d'accès NGINX garde son format par défaut (non JSON) et contient le chemin complet, donc l'identifiant des liens publics. Le passer en JSON avec masquage demande de modifier `docker/nginx.conf` : à proposer au responsable de ce fichier.
- **Double événement lors d'un blocage de connexion.** Le code existant de DV-04 (`auth.ts`) écrit déjà sa propre ligne `auth.login_blocked`, sans `ts` normalisé ni `request_id`. Pour ne pas modifier ce fichier, elle est conservée à côté de l'événement `auth.login_rate_limited` du module 4.7, qui porte l'identifiant de corrélation ; les analyses du plan de réponse s'appuient sur ce dernier.
- **Quelques lignes non JSON au démarrage**, écrites par le code existant (`index.ts`, `db.ts`). Les commandes du plan de réponse les ignorent (`jq -R 'fromjson? | …'`).
- **Pseudonyme sans sel.** `acct-…` cache l'adresse dans les journaux, mais quelqu'un qui connaît déjà l'adresse peut recalculer l'empreinte.
- **`/metrics` sans authentification.** Il n'est protégé que par le réseau (non publié par NGINX). Sur Kubernetes, une NetworkPolicy doit le réserver à Prometheus.
- **Pas d'envoi des alertes.** Elles sont visibles dans Prometheus et Grafana, mais personne n'est prévenu hors de ces écrans (Alertmanager non déployé). Pas de centralisation de type SIEM (bonus porté par Arij Ben Belgacem et Rawen Toumi).
- **Seuils choisis pour le labo**, pas calibrés sur un trafic réel.
- **Images d'observabilité épinglées par version, pas encore par digest.** Après le premier pull, relever les digests (`docker image inspect --format '{{index .RepoDigests 0}}' prom/prometheus:v3.17.0`) et les inscrire dans `compose.observability.yaml`.
- **Détection limitée à ce qui produit une erreur.** Une injection SQL (DV-06) ou une XSS (DV-07) qui réussit répond 200 : ces règles ne la voient pas.

## 6. Déclaration d'usage de l'IA

Un assistant IA (Claude) a produit : `backend/observability.ts`, `backend/shareLinkGuard.ts`, les
3 lignes de `backend/index.ts`, la pile Prometheus/Grafana et ses règles, les scripts
`tests/attacks/`, les tests unitaires, et le premier jet de ce rapport et de `INCIDENT-RESPONSE.md`.
L'assistant a vérifié en local : tests unitaires (6/6, dont le test existant de l'équipe), API
démarrée avec les trois scripts d'attaque (401 puis 429, 404 puis 429, 403), énumération sur
`main` (lien trouvé) puis sur la branche (aucun lien), commandes `jq` du plan de réponse,
`docker compose config`. Il n'a pas pu lancer les conteneurs Prometheus et Grafana.
**Vérifié par Amal Trabelsi sur sa VM (12/12/2026) :** pile complète lancée (backend, frontend,
Prometheus, Grafana) ; force brute rejouée → 5 × 401 puis 429, alerte `DocVaultBruteForceLogin` en
FIRING 6 s après le début de l'attaque ; énumération rejouée → 20 × 404 puis 429, 0 lien trouvé ;
corrélation vérifiée (mêmes `request_id` dans la sortie du script et dans les journaux) ; exercice
IR-01 déroulé de la détection au rétablissement (journal `preuves/4.7-journal-incident.md`) ; tests
de non-régression DV-01 et DV-04 OK ; tableau de bord Grafana affiché pendant les attaques.
Écart corrigé : la description de l'alerte de force brute citait un ancien nom d'événement
(`auth.login_blocked` au lieu de `auth.login_rate_limited`).
