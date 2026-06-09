#!/bin/bash
# verificator macOS — équivalent de verificator.exe pour les postes Mac.
# Reçoit l'URL sebverify://check?nonce=..&base=.. (passée par le wrapper .app).
# Vérifie la signature codesign (ETH) du bundle SEB + détecte VM, puis POST.
#
# Honnêteté : livré non testé sur un vrai Mac (pas de macOS de dev ici). À valider :
#  - le chemin du bundle SEB,
#  - la chaîne d'autorité codesign réelle d'ETH (pour caler expected_signer),
#  - l'enregistrement du schéma sebverify:// (cf. README-mac.md).

SEB="/Applications/Safe Exam Browser.app"
URL="$1"

if [[ "$URL" != sebverify://* ]]; then
  echo "Lance via le .app (double-clic) pour enregistrer sebverify://, puis clique Lancer l'examen."
  exit 0
fi

urldecode() { local s="${1//+/ }"; printf '%b' "${s//%/\\x}"; }
qs="${URL#*\?}"
nonce=""; base=""
IFS='&' read -ra parts <<< "$qs"
for kv in "${parts[@]}"; do
  k="${kv%%=*}"; v="${kv#*=}"
  case "$k" in
    nonce) nonce="$v" ;;
    base)  base="$(urldecode "$v")" ;;
  esac
done
[[ -z "$nonce" || -z "$base" ]] && exit 2

# Version du bundle.
ver="$(defaults read "$SEB/Contents/Info" CFBundleShortVersionString 2>/dev/null)"
[[ -z "$ver" ]] && ver="unknown"

# Signature codesign : valide + sujet/autorité.
if codesign --verify --deep --strict "$SEB" >/dev/null 2>&1; then sigok=true; else sigok=false; fi
auth="$(codesign -dvvv "$SEB" 2>&1 | awk -F= '/^Authority=/{print $2; exit}')"
team="$(codesign -dvvv "$SEB" 2>&1 | awk -F= '/^TeamIdentifier=/{print $2; exit}')"
signer="$auth (Team $team)"
# Échappement JSON minimal.
signer="${signer//\\/}"; signer="${signer//\"/}"

# Détection VM (identité matérielle / hyperviseur).
vm=""
if system_profiler SPHardwareDataType 2>/dev/null | grep -qiE "VMware|Parallels|VirtualBox|QEMU"; then vm="hw"; fi
if ioreg -l 2>/dev/null | grep -qiE "VMware|Parallels|VirtualBox|virtio"; then vm="${vm:-ioreg}"; fi
if [[ -n "$vm" ]]; then vmjson="true"; else vmjson="false"; fi

machineid="$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformUUID/{print $4; exit}')"

payload=$(cat <<JSON
{"platform":"mac","sebversion":"$ver","machineid":"$machineid","hashes":{},
 "sigs":{"Safe Exam Browser.app":{"v":$sigok,"s":"$signer"}},
 "env":{"vm":$vmjson,"vm_reason":"$vm","remote":false}}
JSON
)

curl -s -X POST "$base/local/sebfix/attest_nonce.php?nonce=$nonce" \
     -H 'Content-Type: application/json' --data "$payload"
