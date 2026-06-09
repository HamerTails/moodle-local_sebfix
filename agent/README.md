# Verificator — composant poste étudiant (séparé de SEB)

Strictement **additif** : ne modifie jamais SEB (sinon ses hashs ne matcheraient plus
la baseline). Deux installs séparés côté étudiant :

1. **SEB officiel** — bouton 1 sur la page d'examen (installeur ETH inchangé).
2. **Verificator** — bouton 2 : un zip contenant ce dossier `agent/`. L'étudiant
   lance `install-verificator.ps1` (double‑clic ou clic droit → Exécuter avec
   PowerShell). **Pas besoin d'admin** (HKCU + LOCALAPPDATA).

## Ce que fait l'install
- copie `verificator-agent.ps1` dans `%LOCALAPPDATA%\SebVerificator`
- enregistre le protocole `sebverify://` pour l'utilisateur courant

## Flux ensuite (modèle A, déclenché au clic)
```
clic "Lancer l'examen" (Moodle)
   → la page déclenche sebverify://check?nonce=..&base=..
   → Windows lance verificator-agent.ps1 -Protocol "<url>"
   → l'agent hashe SEB + détecte VM/RDP → POST attest_nonce.php?nonce=..
   → la page poll le résultat : clean → SEB s'ouvre ; tampered → bloqué
```

## Empaqueter le bouton 2
Zipper le dossier `agent/` et héberger le zip ; mettre son URL dans
*Admin Moodle → Plugins locaux → SEB Fix → Verificator download URL*.

## Portée (assumée)
Bloque le crack public (SEBPatch) + VM/RDP grand public. Un attaquant admin qui
réécrit l'agent à la main ou déguise sa VM est hors scope (cf. note au SI).
