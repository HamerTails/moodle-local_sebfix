# Sécuriser les examens SEB — Principes & recommandations (indépendant de l'implémentation)

Ce document décrit **les principes** à reprendre pour durcir les examens Safe Exam
Browser, **sans imposer** le plugin fourni. Le code livré (`sebfix.zip`) n'est qu'une
**implémentation de référence** : vous pouvez l'auditer, le réécrire, ou n'en
reprendre que les idées dans votre propre stack.

---

## 0. Le constat (issu du pentest, cf. rapport joint)
SEB est un client **.NET non obfusqué, open source**. Un outil public (SEBPatch)
remplace 5 binaires et **neutralise toutes les protections client** (mode kiosque,
détection VM, mots de passe, Browser Exam Key). Mettre à jour SEB ne protège
qu'~1 semaine par release. **Conclusion : toute défense purement côté client est
contournable.** Il faut déplacer la confiance ailleurs.

---

## Les 6 principes

### P1 — La confiance vit côté serveur, pas dans le client
Le client (SEB) est sur la machine de l'étudiant → falsifiable. Le serveur (Moodle)
ne l'est pas. **Toute décision « cet examen peut-il s'ouvrir / continuer »** doit
être prise et **appliquée côté serveur**, pas par le client.
> *Mise en œuvre :* le serveur n'émet la config d'examen / n'autorise la tentative
> que si une **attestation** valide existe ; il peut la **révoquer** à tout moment.

### P2 — Vérifier l'intégrité par la SIGNATURE, pas par des hashs figés
Comparer des hashs à une baseline oblige à **maintenir un fichier par version** de
SEB (et bloque les étudiants à jour entre-temps). À la place, vérifier que les
binaires SEB portent une **signature Authenticode valide d'ETH Zürich**.
- **N'importe quelle version officielle passe → zéro maintenance aux MAJ de SEB.**
- Un binaire patché (SEBPatch) **perd la signature ETH** → refusé.
> *Mise en œuvre :* `WinVerifyTrust` + lecture du sujet du certificat ; le serveur
> exige signataire = « ETH ». (Garder une blocklist de hashs de cracks connus en bonus.)

### P3 — Détecter la VM/RDP de façon INDÉPENDANTE de SEB
SEBPatch désactive le détecteur VM **de SEB**. Donc la détection doit venir d'un
composant **indépendant** (votre agent), et le **serveur** tranche.
> *Mise en œuvre :* l'agent lit l'identité matérielle (BIOS/SMBIOS = VMware/VBox/QEMU…)
> et les **outils invité** (vmtoolsd, VBoxService…). **Piège :** ne PAS se fier aux
> services hôte (vmci), aux MAC `00:50:56`, ni à `HypervisorPresent` → **faux positifs**
> sur tout PC ayant VMware/WSL2 *installé* (≠ tourner *dans* une VM).

### P4 — Le navigateur ne peut pas lire le disque → il faut un agent local
Une page web est sandboxée : elle **ne peut pas** hasher/vérifier les binaires SEB.
Un composant local (agent) est **indispensable** pour le contrôle d'intégrité.
Il n'y a pas de contournement — sauf déplacer la vérif hors machine (proctoring).
> *Mise en œuvre :* agent déclenché **au clic** via un schéma d'URL custom
> (`sebverify://…`) ou tournant en tâche de fond. Auth de l'agent par **nonce
> à usage unique** (émis dans la session de l'étudiant) → pas de secret embarqué.

### P5 — Contrôle CONTINU, pas ponctuel
Vérifier seulement au lancement laisse une faille : une fois la config obtenue,
un client cracké **continue de tourner**. Il faut **re-vérifier pendant l'examen**.
> *Mise en œuvre :* heartbeat depuis la page d'examen + **ré-attestation périodique** ;
> si l'intégrité retombe (crack à chaud, VM, coupure) → **révoquer la session côté
> serveur** et verrouiller la page. (Idéalement, un sous-plugin `quizaccess` qui
> refuse la tentative côté serveur tant que la session n'est pas valide.)

### P6 — Jeton de lancement court, à usage unique, lié au poste
La config ne doit pas être rejouable. Émettre un **token court** (≈60 s), **usage
unique**, **lié à l'IP** du poste, exigeant un **client SEB** à la récupération.
> *Mise en œuvre :* HMAC serveur, stocké hashé (révocable), consommé une fois.

---

## Modèle de menace réaliste (à acter avec la direction)
| Profil | Bloqué par P1–P6 ? |
|---|---|
| Étudiant qui télécharge SEBPatch et clique (**99 % du risque**) | **Oui** |
| Étudiant qui lance SEB dans une VM/RDP grand public | **Oui** |
| Crack à chaud pendant l'examen | **Oui** (P5) |
| Expert admin qui réécrit l'agent / déguise sa VM | **Non** (hors portée) |

**Vérité de fond :** sur une machine où l'étudiant est **admin**, aucun agent
logiciel n'est inviolable (pas de racine de confiance sans **TPM**). Ces principes
**élèvent le coût** et **détectent**, ils ne rendent pas la triche impossible.

---

## Recommandations par contexte
- **Postes d'examen gérés par l'école (étudiant NON admin)** → P1–P6 + agent poussé
  par **GPO/Intune**. **Robuste** : l'étudiant ne peut ni tuer ni falsifier l'agent.
- **BYOD (PC perso)** → P1–P6 = bonne couche **anti-tricheur-à-l'outil-public**, mais
  pour un examen à **enjeu réel**, ajouter du **proctoring externe** (la preuve est
  hors de la machine de l'étudiant) et un **design de sujet** anti-lookup.
- **Idéal long terme** → attestation **hardware (TPM measured boot)** : le serveur
  vérifie une mesure signée par le matériel, infalsifiable. Lourd, mais c'est la
  seule vraie « vérification du client par le serveur ».

---

## Si vous reprenez juste les principes — checklist d'intégration
1. [ ] Endpoint serveur qui **émet la config / autorise la tentative** seulement sur attestation valide (P1).
2. [ ] Agent qui **vérifie la signature ETH** des binaires SEB (P2) + **VM/RDP** (P3).
3. [ ] Déclenchement de l'agent **au clic** (schéma custom) ou en fond, auth par **nonce** (P4).
4. [ ] **Heartbeat + ré-attestation** pendant l'examen, **révocation serveur** (P5), idéalement via `quizaccess`.
5. [ ] **Token de lancement** court/usage-unique/lié au poste (P6).
6. [ ] **Politique** : postes gérés (robuste) vs BYOD (+ proctoring pour l'enjeu réel).
7. [ ] **Signer** votre agent (certif école) et le déployer (GPO ou 2 boutons d'install).

---

## Annexe — implémentation de référence fournie (optionnelle)
`sebfix.zip` (plugin Moodle `local/sebfix`) + `verificator/` (agent .exe + source C#)
matérialisent P1–P6. Banc de test Docker dans `testing/`. À prendre tel quel,
adapter, ou simplement lire comme exemple concret. Voir `README-SI.md` pour
l'installation pas-à-pas si vous choisissez de l'utiliser directement.
