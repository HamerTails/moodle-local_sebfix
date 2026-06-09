#!/usr/bin/env bash
# Verificator CONTINU : hash les vrais binaires SEB installés et poste le verdict
# réel toutes les INTERVAL secondes (agent d'attestation, version banc).
set -u
SEBDIR="${SEBDIR:-/mnt/c/Program Files/SafeExamBrowser/Application}"
BASE="http://localhost:8080"
INTERVAL="${1:-10}"
FILES=(SafeExamBrowser.Client.exe SafeExamBrowser.exe SafeExamBrowser.Monitoring.dll \
       SafeExamBrowser.Configuration.dll SafeExamBrowser.UserInterface.Desktop.dll \
       SafeExamBrowser.WindowsApi.dll)

CJAR=$(mktemp)
LT=$(curl -s -c "$CJAR" "$BASE/login/index.php" | grep -oP 'name="logintoken"\s+value="\K[^"]+' | head -1)
curl -s -b "$CJAR" -c "$CJAR" --data-urlencode "username=admin" --data-urlencode "password=Adminpass123!" --data-urlencode "logintoken=$LT" "$BASE/login/index.php" -o /dev/null -L
SK=$(curl -s -b "$CJAR" "$BASE/my/" | grep -oP '"sesskey":"\K[^"]+' | head -1)
echo "agent démarré (sesskey=$SK, intervalle=${INTERVAL}s) — hash de $SEBDIR"

while true; do
  json="{\"sebversion\":\"3.10.1.864\",\"machineid\":\"live-pc\",\"hashes\":{"; sep=""
  for f in "${FILES[@]}"; do
    h=$(sha256sum "$SEBDIR/$f" 2>/dev/null | cut -d' ' -f1)
    json+="$sep\"$f\":\"$h\""; sep=","
  done
  json+="}}"
  r=$(curl -s -b "$CJAR" -X POST "$BASE/local/sebfix/attest.php?sesskey=$SK" -H 'Content-Type: application/json' --data-binary "$json")
  v=$(echo "$r" | grep -oP '"verdict":"\K[^"]+')
  echo "[$(date +%H:%M:%S)] verdict=$v"
  sleep "$INTERVAL"
done