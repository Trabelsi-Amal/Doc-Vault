# Plan de réponse à incident — DocVault (exigence 4.7)

Ce plan couvre les attaques que la télémétrie de DocVault sait détecter. Il suit les cinq phases
demandées par le cahier des charges : **détecter, contenir, éradiquer, rétablir, apprendre**.
Il s'applique uniquement à notre propre instance (labo local ou cluster de l'équipe).

## 1. Rôles

| Rôle | Responsabilité | Dans l'équipe |
|---|---|---|
| Responsable d'incident | Ouvre l'incident, décide du confinement, tient le journal d'incident | Membre d'astreinte (par défaut : Amal Trabelsi, observabilité) |
| Analyste | Lit les journaux et les métriques, établit la chronologie | Membre d'astreinte |
| Correcteur | Prépare et fusionne le correctif (PR + preuves avant/après) | Responsable du code concerné |
| Communication | Prévient l'équipe et, si des données ont fuité, les personnes concernées | Coordination (Arij Trabelsi) |

## 2. Sources de détection

| Source | Où la lire | Ce qu'elle contient |
|---|---|---|
| Alertes Prometheus | `http://127.0.0.1:9090/alerts` (tunnel SSH) | Alertes `DocVault*` en état *firing*, avec le libellé `playbook` qui renvoie à une fiche ci-dessous |
| Tableau de bord Grafana | `http://127.0.0.1:3000` → « DocVault — Sécurité » | Échecs de connexion, 429, liens inconnus, 403, alertes actives |
| Journaux de l'API (JSON) | `docker compose logs backend` | Un événement par ligne : `event`, `request_id`, `ip`, `account` (pseudonyme), `route`, `status` |

Règle : les journaux ne contiennent ni mot de passe, ni jeton, ni contenu de document, ni
identifiant de lien de partage, ni adresse e-mail en clair. Un compte apparaît sous la forme
`acct-<16 hex>` (empreinte SHA-256 de l'adresse).

Outils utiles sur la VM : `sudo apt install -y jq`. Les commandes utilisent `jq -R 'fromjson? | …'` pour ignorer
les quelques lignes non JSON écrites au démarrage par le code existant.
Chaque réponse de l'API porte l'en-tête `X-Request-Id` : c'est la même valeur que `request_id` dans les journaux.

## 3. Fiches réflexes

### IR-01 — Force brute sur la connexion (alerte `DocVaultBruteForceLogin`)

**Détecter**
```bash
# Qui, et sur quels comptes ? (10 dernières minutes)
docker compose logs backend --since 10m --no-log-prefix \
  | jq -rR 'fromjson? | select(.event=="auth.login_failed" or .event=="auth.login_rate_limited") | [.ts,.event,.ip,.account] | @tsv'
# Volume par adresse et par compte
docker compose logs backend --since 10m --no-log-prefix \
  | jq -rR 'fromjson? | select(.event=="auth.login_failed") | "\(.ip) \(.account)"' | sort | uniq -c | sort -rn
# Point critique : une connexion RÉUSSIE sur un compte visé juste après la rafale ?
docker compose logs backend --since 10m --no-log-prefix \
  | jq -rR 'fromjson? | select(.event=="auth.login_success") | [.ts,.ip,.account,.request_id] | @tsv'
```
Gravité : **haute** si un `auth.login_success` suit la rafale sur le même `account` (compte
probablement compromis) ; **moyenne** sinon (tentative bloquée).

**Contenir**
- Automatique : après 5 échecs sur un compte (ou 20 sur une adresse) en 15 minutes, l'API répond 429 (correctif DV-04).
- Si un compte visé s'est connecté après la rafale : un administrateur le retrouve (`GET /api/v1/admin/users` ;
  le pseudonyme se recalcule avec `printf '%s' 'adresse@exemple' | sha256sum | cut -c1-16`), puis le suspend,
  ce qui supprime aussi ses sessions :
  ```bash
  curl -s -X PATCH "$A/admin/users/<user_id>/status" -H "Authorization: Bearer $TOKEN_ADMIN" \
    -H 'Content-Type: application/json' -d '{"status":"suspended"}'
  ```
- Si une adresse source externe insiste : la refuser dans `docker/nginx.conf` (`deny <ip>;` dans `location /api/`), puis reconstruire le frontend. Dans le labo Docker, toutes les requêtes viennent de la passerelle du réseau (voir limites) : ne pas bloquer cette adresse.

**Éradiquer**
- Réinitialiser le mot de passe du compte compromis et vérifier son journal d'audit (`GET /api/v1/admin/audit-logs`) : documents consultés ou téléchargés après la connexion suspecte.
- Si la rafale a contourné le verrouillage : correctif + test dans `tests/non-regression-lot1.sh` (DV-04).

**Rétablir**
- Réactiver le compte (`{"status":"active"}`) après changement du mot de passe.
- Vérifier que l'alerte repasse à l'état *inactive* (fenêtre de 2 minutes) et que les connexions légitimes répondent 200.

**Apprendre** → section 4.

### IR-02 — Énumération de liens publics / phrases secrètes (alertes `DocVaultShareLinkEnumeration`, `DocVaultSharePassphraseGuessing`)

**Détecter**
```bash
docker compose logs backend --since 10m --no-log-prefix \
  | jq -rR 'fromjson? | select(.event|startswith("share.")) | [.ts,.event,.ip,.request_id] | @tsv'
# Un lien a-t-il été trouvé pendant la rafale ? (share.link_opened = lien valide ouvert ou téléchargé)
docker compose logs backend --since 10m --no-log-prefix \
  | jq -rR 'fromjson? | select(.event=="share.link_opened") | [.ts,.ip,.request_id] | @tsv'
```
Gravité : **haute** si un `share.link_opened` vient de l'adresse qui
énumère (un document a été exposé) ; **moyenne** sinon.

**Contenir**
- Automatique : au-delà de 20 échecs en 5 minutes, l'adresse reçoit 429 (`share.lookup_throttled`).
- Si un lien a été trouvé : retrouver le document dans le journal d'audit de l'application
  (`GET /api/v1/admin/audit-logs`, accès du même moment), puis son propriétaire révoque le lien :
  ```bash
  curl -s -X DELETE "$A/documents/<document_id>/share" -H "Authorization: Bearer $TOKEN_PROPRIETAIRE"
  ```

**Éradiquer**
- Vérifier qu'aucun lien n'a un identifiant faible : au démarrage, l'API renomme tout lien qui n'est pas `lnk-<48 hex>` (événement `share.predictable_links_rotated`, `backend/shareLinkGuard.ts`).
- Pour un document exposé : recréer le lien avec une phrase secrète et une expiration courte.

**Rétablir**
- Communiquer le nouveau lien aux destinataires légitimes par un autre canal.
- Rejouer `bash tests/attacks/share-enum.sh` : 0 lien trouvé, puis 429.

### IR-03 — Accès anormal, série de 403 (alerte `DocVaultAccessDeniedSpike`)

**Détecter**
```bash
docker compose logs backend --since 10m --no-log-prefix \
  | jq -rR 'fromjson? | select(.event=="http.request" and .status==403) | "\(.ip) \(.route)"' | sort | uniq -c | sort -rn
```
Une même adresse qui accumule des 403 sur `/api/v1/documents/:id…` cherche des documents d'autrui
(IDOR, DV-02) ; sur `/api/v1/admin/…`, elle tente une élévation de rôle (DV-03).

**Contenir** : retrouver toutes les lignes d'une requête avec son `request_id`, identifier le compte,
puis le suspendre comme en IR-01.
**Éradiquer** : vérifier que les correctifs DV-02 et DV-03 sont en place (`tests/non-regression-lot1.sh`).
**Rétablir** : réactiver le compte si l'activité était légitime (erreur d'interface, lien périmé).

### IR-00 — Télémétrie aveugle (alerte `DocVaultBackendDown`)

L'API ne répond plus à Prometheus : aucune autre alerte n'est fiable. `docker compose ps`,
`docker compose logs backend --tail 50`, puis redémarrage (`docker compose up -d backend`).
Un arrêt provoqué (déni de service) se traite comme un incident à part entière.

## 4. Apprendre (après chaque incident)

Sous 48 h, le responsable d'incident rédige une note sans recherche de coupable :
chronologie, cause racine, ce qui a fonctionné, ce qui a manqué (alerte trop tardive, journal
incomplet), actions correctives avec responsable et échéance. Chaque action devient une issue
GitHub ; les seuils d'alerte trop bruyants ou trop lâches sont ajustés dans
`observability/prometheus/alerts.yml`.

## 5. Journal d'incident (modèle)

| Champ | Valeur |
|---|---|
| Identifiant | INC-AAAA-MM-JJ-NN |
| Alerte et fiche | ex. `DocVaultShareLinkEnumeration` / IR-02 |
| Heure de l'alerte (UTC) | |
| Heure de prise en charge | |
| Adresse(s) source, compte(s) visé(s) | |
| `request_id` représentatifs | |
| Données exposées ? | oui / non — lesquelles |
| Confinement (action, heure) | |
| Éradication (correctif, PR) | |
| Rétablissement (vérification, heure) | |
| Leçons et actions | |

Le déroulé de démonstration (attaque rejouée → alerte → fiche) est consigné, avec ses captures,
dans `RAPPORT-4.7-OBSERVABILITE.md`.
