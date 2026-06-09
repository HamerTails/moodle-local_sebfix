<?php
/**
 * Endpoint de battement (R-3) — appelé en AJAX par la page d'examen DANS SEB.
 * Auth = session Moodle de l'étudiant + sesskey (pas le token brut : la page
 * navigateur ne le possède pas). On vérifie que le token appartient à l'user.
 * Réponse {valid,kill,...} : si kill=1, la page se verrouille.
 */

require_once(__DIR__ . '/../../config.php');

use local_sebfix\heartbeat_manager;

require_login();
require_sesskey();

global $DB, $USER;
header('Content-Type: application/json');

$tokenid = required_param('id', PARAM_INT);
$token = $DB->get_record('local_sebfix_token', ['id' => $tokenid]);
if (!$token || (int) $token->userid !== (int) $USER->id) {
    http_response_code(403);
    echo json_encode(['valid' => false, 'kill' => 1, 'reason' => 'not_owner']);
    exit;
}

echo json_encode(heartbeat_manager::beat($tokenid));
