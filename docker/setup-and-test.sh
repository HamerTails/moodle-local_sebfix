#!/usr/bin/env bash
# Démarre le banc, installe le plugin, joue un smoke test des endpoints.
# Usage : bash setup-and-test.sh
set -euo pipefail
cd "$(dirname "$0")"

BASE="http://localhost:8080"
ADMIN_USER="admin"
ADMIN_PASS="Adminpass123!"
CJAR="$(mktemp)"

echo "==> 1. docker compose up"
docker compose up -d

echo "==> 2. attente de l'install Moodle (peut prendre 2-4 min au 1er boot)"
for i in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/login/index.php" || true)
  [ "$code" = "200" ] && { echo "    Moodle up (HTTP 200)"; break; }
  echo "    ... ($i) http=$code"; sleep 10
done

echo "==> 3. injection du secret HMAC + upgrade plugin (cli, non interactif)"
docker compose exec -T moodle bash -lc '
  CFG=/opt/bitnami/moodle/config.php
  grep -q sebfix_secret "$CFG" || sed -i "s#require_once#\$CFG->sebfix_secret = \"$(openssl rand -hex 32)\";\nrequire_once#" "$CFG"
  php /opt/bitnami/moodle/admin/cli/upgrade.php --non-interactive --allow-unstable
'

echo "==> 4. vérification des tables créées"
docker compose exec -T mariadb bash -lc \
  'mysql -ubn_moodle -pbn_moodle bitnami_moodle -e "show tables like \"mdl_local_sebfix%\";"'

echo "==> 5. login admin (récupération du token de session + sesskey)"
LOGINTOKEN=$(curl -s -c "$CJAR" "$BASE/login/index.php" \
  | grep -oP 'name="logintoken"\s+value="\K[^"]+' | head -1)
curl -s -b "$CJAR" -c "$CJAR" -d "username=$ADMIN_USER&password=$ADMIN_PASS&logintoken=$LOGINTOKEN" \
  "$BASE/login/index.php" -o /dev/null
SESSKEY=$(curl -s -b "$CJAR" "$BASE/my/" | grep -oP '"sesskey":"\K[^"]+' | head -1)
echo "    sesskey=$SESSKEY"

echo "==> 6. attest.php : poste PROPRE (hashs baseline) => verdict clean"
curl -s -b "$CJAR" -X POST "$BASE/local/sebfix/attest.php?sesskey=$SESSKEY" \
  -H 'Content-Type: application/json' \
  --data-binary @payloads/attest_clean.json
echo

echo "==> 7. attest.php : poste PATCHÉ (1 hash SEBPatch v1.9) => verdict tampered"
curl -s -b "$CJAR" -X POST "$BASE/local/sebfix/attest.php?sesskey=$SESSKEY" \
  -H 'Content-Type: application/json' \
  --data-binary @payloads/attest_tampered.json
echo

echo "==> Smoke test terminé. Détails complets via l'UI : $BASE (admin / $ADMIN_PASS)"
rm -f "$CJAR"
