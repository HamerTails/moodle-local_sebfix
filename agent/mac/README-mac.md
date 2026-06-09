# Verificator macOS — build & install

> **Statut : fourni, NON testé sur un vrai Mac** (pas de macOS de dev côté auteur).
> À valider sur un Mac avant déploiement. Les principes sont identiques à Windows ;
> seuls les outils changent (`codesign`, `ioreg`, schéma URL via `.app`).

## Fichiers
- `verificator-mac.sh` — la logique : vérifie la signature **codesign** du bundle SEB
  (valide + signataire ETH), détecte VM, et POST sur `attest_nonce.php`.
- `SebVerificator.applescript` — wrapper qui gère `sebverify://` (`on open location`).

## Construire le .app (sur un Mac)
```bash
# 1. compiler le wrapper AppleScript en application
osacompile -o SebVerificator.app SebVerificator.applescript

# 2. embarquer le script
mkdir -p SebVerificator.app/Contents/Resources
cp verificator-mac.sh SebVerificator.app/Contents/Resources/
chmod +x SebVerificator.app/Contents/Resources/verificator-mac.sh

# 3. déclarer le schéma sebverify:// dans Info.plist
/usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes array" SebVerificator.app/Contents/Info.plist
/usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0:CFBundleURLName string com.sebfix.verify" SebVerificator.app/Contents/Info.plist
/usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes array" SebVerificator.app/Contents/Info.plist
/usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string sebverify" SebVerificator.app/Contents/Info.plist
```

## Installer (poste étudiant)
- Déplacer `SebVerificator.app` dans `~/Applications` (ou `/Applications`).
- Le lancer une fois (double-clic) → Launch Services enregistre `sebverify://`
  (au besoin : `/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f SebVerificator.app`).
- macOS Gatekeeper avertira si l'app n'est pas signée/notariée → **signer + notariser**
  avec un certif Apple Developer de l'école pour un déploiement propre.

## Signataire macOS — CONFIRMÉ sur runner GitHub macOS (2026-06-04)
Contrairement à Windows (cert « ETH Zürich »), le SEB **macOS** est signé :
```
Authority=Developer ID Application: Daniel Schneider (6F38DNSC7X)
TeamIdentifier=6F38DNSC7X
codesign --verify --deep --strict  → VALIDE
```
→ Le réglage Moodle `expected_signer_mac` est donc **`6F38DNSC7X`** (Team ID Apple
du projet SEB, stable) — **PAS « ETH »**. (Daniel Schneider = dev principal SEB à l'ETH.)

## À CALER sur un vrai Mac
1. **Chemin du bundle SEB** : confirmer `/Applications/Safe Exam Browser.app`.
2. **Si Apple fait tourner le certif** : re-lire `codesign -dvvv … | grep TeamIdentifier=`
   et mettre à jour `expected_signer_mac`.
3. Déclencher `sebverify://check?nonce=test&base=...` et vérifier le POST.

## .app déjà compilé
`build/SebVerificator-app.zip` = le `.app` produit par le runner macOS (non signé).
Pour la prod : le **signer + notariser** avec le certif Apple Developer de l'école,
sinon Gatekeeper le bloque (l'étudiant devra faire clic droit → Ouvrir).

## Déploiement
- Postes gérés (MDM Jamf/Intune) : pousser le `.app` + l'enregistrement du schéma.
- BYOD : 2e bouton de téléchargement = un `.dmg`/`.zip` du `.app` signé+notarisé.
