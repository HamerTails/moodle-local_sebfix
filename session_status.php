<?php
/**
 * Poll de statut de session (R-3) — la page d'examen interroge ça pour se
 * verrouiller dès que la session devient invalide (ré-attestation tampered,
 * trou de heartbeat, révocation). Lecture seule, auth par session Moodle.
 */

require_once(__DIR__ . '/../../config.php');

use local_sebfix\session;

require_login();

global $DB, $USER;
header('Content-Type: application/json');

$tokenid = required_param('id', PARAM_INT);
$token = $DB->get_record('local_sebfix_token', ['id' => $tokenid]);
if (!$token || (int) $token->userid !== (int) $USER->id) {
    http_response_code(403);
    echo json_encode(['valid' => false, 'reason' => 'not_owner']);
    exit;
}

echo json_encode(session::validate($token));
