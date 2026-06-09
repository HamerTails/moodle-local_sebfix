<?php
/**
 * Endpoint de récupération de config SEB — version durcie.
 *
 * Avant : retournait la config dès que le HMAC temporel matchait (rapport §6.1).
 * Maintenant : exige token court + usage unique + binding poste + attestation,
 * puis seulement émet le .seb, et arme le heartbeat de session.
 *
 * Appelé par SEB (pas par un navigateur). Pas de session Moodle ici : le token
 * EST l'authentification de la requête.
 */

define('NO_MOODLE_COOKIES', true); // requête machine, pas de session utilisateur
require_once(__DIR__ . '/../../config.php');

use local_sebfix\security;
use local_sebfix\token_manager;

$tokenid = required_param('id', PARAM_INT);
$raw     = required_param('tok', PARAM_RAW);

// SEB sonde la ressource avec une requête HEAD AVANT le GET réel
// (NetworkResourceLoader). Un HEAD ne doit PAS consommer le token usage-unique :
// on confirme juste que la ressource existe, toute la validation se fait au GET.
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'HEAD') {
    header('Content-Type: application/seb');
    header('Cache-Control: no-store');
    exit;
}

// Liaisons observées au moment où SEB récupère la config.
$live = [
    'ip'  => security::client_ip(),
    'ja3' => security::client_ja3(),
    'ua'  => security::client_ua(),
];

// Journalise toujours le BEK/ConfigKey reçus (utiles en post-mortem) même si
// on ne s'y fie pas pour décider (un client patché les falsifie, rapport §6.3).
$bek = security::request_bek();
$ck  = security::config_key();

try {
    $rec = token_manager::consume($raw, $live);
} catch (moodle_exception $e) {
    // Réponse volontairement opaque et uniforme : on ne dit pas À SEB pourquoi
    // ça a échoué (ne pas guider l'attaquant). Le motif précis est en base/log.
    \local_sebfix\audit::log_failure($tokenid, $e->errorcode, $live, $bek, $ck);
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Forbidden.';
    exit;
}

// À ce stade : token valide, frais, lié au poste, attestation propre.
// On arme le suivi heartbeat de la session (R-3).
\local_sebfix\heartbeat_manager::arm((int) $rec->id);
\local_sebfix\audit::log_success((int) $rec->id, $live, $bek, $ck);

// Construction de la config .seb à servir.
// En intégration réelle : récupérer le template .seb de l'examen (cmid),
// y injecter dynamiquement le Browser Exam Key de session et l'URL de heartbeat,
// puis chiffrer/encoder selon le mode SEB (plist clair, ou PKCS7 si chiffré).
$config = \local_sebfix\config_builder::build_for_cmid(
    (int) $rec->cmid,
    (int) $rec->id
);

header('Content-Type: ' . $config['mimetype']);
header('Content-Disposition: attachment; filename="exam.seb"');
header('Cache-Control: no-store');
echo $config['body'];
