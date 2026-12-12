#!/usr/bin/env bash
# 4.7 (bonus) — Attaque rejouée n°3 : accès anormal, série de 403 sur l'API d'administration
# (déclenche DocVaultAccessDeniedSpike, fiche IR-03).
# Usage : bash tests/attacks/access-denied.sh [base_url] [nombre_essais]
set -u
A="${1:-http://127.0.0.1:8080/api/v1}"
N="${2:-12}"
J='Content-Type: application/json'
S="$(date +%s)$RANDOM"
T=$(curl -s -X POST "$A/auth/register" -H "$J" \
  -d "{\"name\":\"Curieux\",\"email\":\"curieux.$S@example.test\",\"password\":\"MotDePasse-$S\"}" | sed -E 's/.*"token":"([^"]+)".*/\1/')
echo "Accès anormal : un compte « user » appelle $N fois l'API d'administration ($(date -u +%H:%M:%SZ))"
for i in $(seq 1 "$N"); do
  printf 'GET /admin/users -> HTTP %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$A/admin/users" -H "Authorization: Bearer $T")"
done
echo "Attendu : 403 à chaque fois. Détection : alerte DocVaultAccessDeniedSpike."
