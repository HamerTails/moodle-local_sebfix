<?php
// Plugin durci local/sebfix — implémentation de référence.
// Objectif : déplacer la confiance du client SEB (incontournablement patchable)
// vers le serveur, seul élément que l'étudiant ne contrôle pas.
// NB : ne rend PAS SEB "inviolable" — augmente le coût d'attaque et détecte
// le poste trafiqué. Voir README.md §"Modèle de menace".

defined('MOODLE_INTERNAL') || die();

$plugin->component = 'local_sebfix';
$plugin->version   = 2026060106;       // YYYYMMDDXX
$plugin->requires  = 2022112800;       // Moodle 4.1+
$plugin->maturity  = MATURITY_BETA;
$plugin->release   = '2.0-hardened';
