# local/sebfix — Durcissement anti-triche SEB + Moodle — Note de déploiement (SI)

## 1. Ce que c'est
Un plugin Moodle (`local/sebfix`) + un petit agent poste (`verificator.exe`) qui
renforcent l'intégrité des examens sous Safe Exam Browser. Le contrôle est
déplacé **côté serveur** (que l'étudiant ne contrôle pas) ; SEB n'est **jamais
modifié**.

## 2. Ce que ça bloque — et ce que ça ne bloque pas (à lire avant tout)
**Bloque :**
- le **crack public SEBPatch** (`patch-seb.exe`) : binaires SEB patchés détectés (signature invalide / hash de crack connu) → examen refusé ;
- **SEB lancé dans une VM grand public** (VMware/VirtualBox/Hyper-V/QEMU) et les **sessions RDP** ;
- la **session déjà ouverte** qui survivrait après un crack à chaud : heartbeat + ré‑attestation continue → la page se verrouille en quelques secondes.

**Ne bloque pas (assumé) :** un attaquant **admin de sa machine** qui réécrit
l'agent à la main ou déguise sa VM. Aucune défense logicielle sur une machine
que l'étudiant contrôle n'est inviolable (pas de racine de confiance sans TPM).

> **Conséquence pour le SI :** sur postes **gérés non‑admin**, c'est robuste. Sur
> **BYOD** (PC perso), ça arrête l'écrasante majorité (le tricheur à l'outil
> public) mais pas l'expert. Pour un examen à **enjeu réel**, compléter par du
> **proctoring externe** — c'est la seule parade qui ne dépend pas de la machine
> de l'étudiant.

## 3. Architecture
```
Navigateur (clic "Lancer l'examen")
  → launch.php émet un NONCE + lien sebverify://         [serveur]
  → verificator.exe (poste étudiant) : hash SEB + vérifie SIGNATURE ETH + détecte VM/RDP
  → POST attest_nonce.php (autorisé par le nonce)         [serveur tranche]
  → clean : config SEB émise (token court, usage unique) → SEB s'ouvre
  → tampered : examen refusé
Pendant l'examen : heartbeat (lib.php) → ré‑valide en continu → verrouille si crack/VM/coupure
```

**Contrôle d'intégrité principal = signature Authenticode.** Le verificator
vérifie que les binaires SEB sont **signés ETH Zürich** (`CN=ETH Zürich…`).
N'importe quelle version officielle passe → **aucune maintenance lors des MAJ
de SEB**. Un binaire patché perd la signature → refusé.

## 4. Installation (Moodle)
1. **Plugin** : *Admin → Plugins → Installer un plugin → déposer `sebfix.zip`*
   (ou copier le dossier `sebfix/` dans `moodle/local/`), puis lancer la mise à jour.
2. **Secret HMAC** dans `config.php` :
   ```php
   $CFG->sebfix_secret = '<64 hex>'; // openssl rand -hex 32
   ```
3. **Réglages** (*Plugins locaux → SEB Fix*) :
   - `verify_signature = Oui` (recommandé, zéro maintenance)
   - `expected_signer = ETH` (Windows) ; `expected_signer_mac = 6F38DNSC7X`
     (macOS : SEB y est signé « Developer ID: Daniel Schneider », Team ID 6F38DNSC7X — confirmé)
   - `require_attestation = Oui`, `attest_ttl = 30`, `heartbeat_maxgap = 10`
   - `bind_ip = Oui`, `require_seb_client = Oui`, `verify_hashes = Non`
4. **Téléchargements (auto par OS, rien à épingler)** :
   - SEB : les liens par défaut pointent la **dernière** version officielle selon l'OS
     (`seb_url_win` = seb-win-refactoring/releases/latest, `seb_url_mac` = seb-mac/releases/latest) → **aucune MAJ à faire**.
   - Verificator : par défaut servi par `download.php` (Windows `.exe`) et `download.php?os=mac` (macOS `.app`).
     Pour la prod : héberger un `.exe` **signé** (certif école → pas de SmartScreen) et un `.app` **signé+notarisé**
     (certif Apple Developer école → pas de Gatekeeper), puis renseigner `verificator_url_win` / `verificator_url_mac`.
5. **Lien d'examen** : remplacer le lancement SEB des quiz par
   `/local/sebfix/launch.php?cmid=<cmid>` (les 2 boutons d'install y sont affichés).

## 5. Côté étudiant (BYOD) — deux installs séparées, une fois
- **Bouton 1** : SEB officiel (inchangé).
- **Bouton 2** : `verificator.exe` → double‑clic → s'installe **sans admin**
  (copie `%LOCALAPPDATA%\SebVerificator` + enregistre `sebverify://`).
- Ensuite : clic *Lancer l'examen* → « Ouvrir verificator.exe ? » → Ouvrir.

## 6. Production : à faire avant déploiement réel
- **Signer `verificator.exe`** (certif école) → supprime l'alerte SmartScreen.
- **Auth de l'agent** : remplacer le login formulaire (de test) par un **token
  Web Service Moodle par étudiant**, ou la session SSO. Voir `verificator/verificator-agent.ps1`.
- **Postes gérés** : pousser le verificator par **GPO/Intune** (tâche planifiée) → zéro action étudiant.
- Tester avec le banc fourni (`testing/`, Docker) avant la prod.

## 7. Contenu du paquet
- `sebfix.zip` — plugin Moodle prêt à installer.
- `verificator/` — `verificator.exe` + source C# (`verificator.cs`) + installeur
  PowerShell + agent boucle (`verificator-agent.ps1`) + README.
- `testing/` — banc Docker (Moodle 4.5 + MariaDB) pour valider avant prod.
- le rapport de pentest SEB (joint séparément) — l'audit qui motive tout ça.

## 8. Maintenance
- **MAJ de SEB** : rien à faire (mode signature).
- **Si rotation du certif ETH** : ajuster `expected_signer`.
- **Nouveau crack** : ajouter ses hashs dans `knownhashes/blocklist.json` (bonus ;
  la signature le couvre déjà).
