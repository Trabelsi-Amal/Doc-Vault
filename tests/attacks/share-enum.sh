#!/usr/bin/env bash
# 4.7 — Attaque rejouée n°2 : énumération de liens de partage publics
# (déclenche DocVaultShareLinkEnumeration, fiche IR-02).
# Usage : bash tests/attacks/share-enum.sh [base_url] [nombre_essais]
# UNIQUEMENT contre notre propre instance (règle impérative du cahier des charges).
set -u
A="${1:-http://127.0.0.1:8080/api/v1}"
N="${2:-30}"
J='Content-Type: application/json'

echo "Énumération : $N identifiants devinés (lnk-01, lnk-02, ...) ($(date -u +%H:%M:%SZ))"
found=0
for i in $(seq 1 "$N"); do
  id=$(printf 'lnk-%02d' "$i")
  code=$(curl -s -o /tmp/share-enum.$$ -w '%{http_code}' -X POST "$A/documents/public/$id" -H "$J" -d '{}')
  case "$code" in
    200) found=$((found+1)); printf '%s -> HTTP 200  LIEN TROUVÉ : %s\n' "$id" "$(sed -E 's/.*"title":"([^"]*)".*/document « \1 »/' /tmp/share-enum.$$)";;
    429) printf '%s -> HTTP 429  bloqué par le garde-fou\n' "$id";;
    *)   printf '%s -> HTTP %s\n' "$id" "$code";;
  esac
done
rm -f /tmp/share-enum.$$
echo "Liens trouvés : $found"
echo "Avant correction : lnk-01 répond 200. Après correction : 0 lien trouvé, puis 429 au-delà de 20 échecs."
echo "Détection : alerte DocVaultShareLinkEnumeration dans Prometheus (http://127.0.0.1:9090/alerts) sous 10 s."
