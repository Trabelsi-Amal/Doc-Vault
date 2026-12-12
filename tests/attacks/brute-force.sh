#!/usr/bin/env bash
# 4.7 — Attaque rejouée n°1 : force brute sur la connexion (déclenche DocVaultBruteForceLogin, fiche IR-01).
# Usage : bash tests/attacks/brute-force.sh [base_url] [nombre_essais]
# UNIQUEMENT contre notre propre instance (règle impérative du cahier des charges).
set -u
A="${1:-http://127.0.0.1:8080/api/v1}"
N="${2:-10}"
J='Content-Type: application/json'
S="$(date +%s)$RANDOM"
VICTIM="victime.$S@example.test"

# Compte cible jetable, créé pour l'exercice.
curl -s -o /dev/null -X POST "$A/auth/register" -H "$J" \
  -d "{\"name\":\"Victime\",\"email\":\"$VICTIM\",\"password\":\"BonMotDePasse-$S\"}"

echo "Force brute : $N mots de passe faux contre un compte de test ($(date -u +%H:%M:%SZ))"
for i in $(seq 1 "$N"); do
  out=$(curl -s -o /dev/null -D - -w '%{http_code}' -X POST "$A/auth/login" -H "$J" \
    -d "{\"email\":\"$VICTIM\",\"password\":\"essai-$i\"}")
  code="${out: -3}"
  rid=$(printf '%s' "$out" | tr -d '\r' | sed -n 's/^[Xx]-[Rr]equest-[Ii]d: //p')
  printf 'essai %2d -> HTTP %s  request_id=%s\n' "$i" "$code" "$rid"
done
echo "Attendu : 401 pour les 5 premiers essais, puis 429 (verrouillage DV-04)."
echo "Détection : alerte DocVaultBruteForceLogin dans Prometheus (http://127.0.0.1:9090/alerts) sous 10 s."
