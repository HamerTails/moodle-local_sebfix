# Lancer le vrai SEB sur le quiz du banc

Pré-requis (déjà vrais ici) :
- Docker tourne, Moodle sur http://localhost:8080 (admin / Adminpass123!)
- SEB 3.10.1.864 installé sous `C:\Program Files\SafeExamBrowser\` (propre, hashs vérifiés)
- Plugin réglé : `require_attestation=0`, `bind_ip=0`, `require_seb_client=1`
  (friction minimale pour cette 1re démo)

## Phase A — voir SEB verrouiller le quiz

1. **Navigateur Windows** (Firefox/Chrome) → http://localhost:8080
   → se connecter **admin / Adminpass123!**
2. Aller sur **http://localhost:8080/local/sebfix/launch.php?cmid=1**
3. Cliquer **« Launch exam »**.
   → le navigateur propose *« Ouvrir Safe Exam Browser ? »* → **Ouvrir**.
4. SEB démarre, récupère sa config via `seb://…/config_token.php?…` (notre endpoint
   gardé), passe en **plein écran kiosque** et ouvre le quiz.
5. SEB démarre une session vierge → **se reconnecter admin / Adminpass123!**
   dans SEB → tu atterris sur le quiz, écran verrouillé (Alt+Tab bloqué,
   barre des tâches masquée, pas de barre d'adresse).
6. **Sortir** : bouton *Quitter* en bas à droite de SEB → confirmer
   (pas de mot de passe de quit) → retour Windows.

> Quiz sans question pour l'instant → page d'intro affichée sous verrou.
> Pour composer pour de vrai : dans l'UI Moodle, Quiz → *Banque de questions*
> → ajouter une Vrai/Faux (30 s), puis relancer.

## Phase B — voir le gate R-1 bloquer (attestation)

Réactiver l'attestation :
```
docker exec -u daemon docker-moodle-1 /opt/bitnami/php/bin/php \
  /opt/bitnami/moodle/admin/cli/cfg.php --component=local_sebfix --name=require_attestation --set=1
```
Maintenant `launch.php` refuse (409 « relance le verificator ») tant qu'aucune
attestation **clean** n'existe pour l'utilisateur. Le script `verificator-agent.ps1`
(à fournir) hache le SEB local et POST le résultat sur `attest.php` :
- SEB propre (ton cas) → verdict clean → launch autorisé.
- SEB après `patch-seb.exe` → verdict tampered → launch reste bloqué.

## Remettre le banc strict (prod-like)
```
... --name=require_attestation --set=1
... --name=bind_ip --set=1
```

## Si le clic ne lance pas SEB
- Vérifier que le scheme `seb://` est associé à SEB (réparer l'install SEB).
- Fallback : enregistrer la config et l'ouvrir à la main —
  `curl "<URL seb:// convertie en http://>" -o exam.seb` puis double-clic
  (le token expire en 60 s, à enchaîner vite).
```
