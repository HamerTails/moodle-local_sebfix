#!/usr/bin/env bash
# Verificator de test : hash les binaires SEB installés et les envoie à attest.php,
# puis tente launch.php. Sert à dérouler la Phase B (propre vs patché) depuis Kali.
# Usage : bash verificator.sh
set -euo pipefail

SEBDIR="${SEBDIR:-/mnt/c/Program Files/SafeExamBrowser/Application}"
BASE="http://localhost:8080"
VER="3.10.1.864"
FILES=(SafeExamBrowser.Client.exe SafeExamBrowser.exe SafeExamBrowser.Monitoring.dll \
       SafeExamBrowser.Configuration.dll SafeExamBrowser.UserInterface.Desktop.dll \
       SafeExamBrowser.WindowsApi.dll)

# 1. Construire le JSON des hashs
json="{\"sebversion\":\"$VER\",\"machineid\":\"$(hostname)-real\",\"hashes\":{"
sep=""
for f in "${FILES[@]}"; do
  h=$(sha256sum "$SEBDIR/$f" 2>/dev/null | cut -d' ' -f1)
  json+="$sep\"$f\":\"$h\""; sep=","
done
json+="}}"

# 2. Login admin
CJAR=$(mktemp)
LT=$(curl -s -c "$CJAR" "$BASE/login/index.php" | grep -oP 'name="logintoken"\s+value="\K[^"]+' | head -1)
curl -s -b "$CJAR" -c "$CJAR" --data-urlencode "username=admin" --data-urlencode "password=Adminpass123!" --data-urlencode "logintoken=$LT" "$BASE/login/index.php" -o /dev/null -L
SK=$(curl -s -b "$CJAR" "$BASE/my/" | grep -oP '"sesskey":"\K[^"]+' | head -1)

# 3. POST attestation
echo "=== ATTESTATION (verificator -> attest.php) ==="
curl -s -b "$CJAR" -X POST "$BASE/local/sebfix/attest.php?sesskey=$SK" \
     -H 'Content-Type: application/json' --data-binary "$json"
echo

# 4. Tenter launch.php (gate R-1)
echo "=== LAUNCH (gate R-1) ==="
code=$(curl -s -b "$CJAR" -o /tmp/launchres.json -w '%{http_code}' -X POST "$BASE/local/sebfix/launch.php" \
     --data-urlencode "issue=1" --data-urlencode "cmid=1" --data-urlencode "sesskey=$SK" --data-urlencode "fp=x")
echo "HTTP=$code  body=$(cat /tmp/launchres.json)"
[ "$code" = "200" ] && echo "-> LAUNCH AUTORISÉ (config délivrée)" || echo "-> LAUNCH BLOQUÉ (le tricheur n'obtient pas de config)"
rm -f "$CJAR"