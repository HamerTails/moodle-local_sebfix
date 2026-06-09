<?php
/**
 * Attestation autorisée par NONCE (modèle A) — appelée par le verificator local,
 * déclenché au clic via sebverify://. Pas de session Moodle : le nonce (émis par
 * launch.php dans la session de l'étudiant) autorise UNE attestation pour le
 * (user, cmid) qu'il porte.
 *
 * POST JSON : { "sebversion":..., "hashes":{...}, "env":{...} }, nonce en query.
 */

define('NO_MOODLE_COOKIES', true);
require_once(__DIR__ . '/../../config.php');

use local_sebfix\nonce;
use local_sebfix\attestation_manager;

header('Content-Type: application/json');

$raw = required_param('nonce', PARAM_ALPHANUM);
$n = nonce::resolve($raw);
if (!$n || $n->status !== 'pending' || time() > (int) $n->expiresat) {
    http_response_code(403);
    echo json_encode(['error' => 'invalid_or_expired_nonce']);
    exit;
}

$in = json_decode(file_get_contents('php://input'), true);
// Besoin de hashs OU de signatures (macOS n'envoie que des signatures).
if (!is_array($in) || (empty($in['hashes']) && empty($in['sigs']))) {
    http_response_code(400);
    echo json_encode(['error' => 'bad_request']);
    exit;
}

$version = (string) ($in['sebversion'] ?? 'unknown');
$hashes  = [];
foreach ((array) ($in['hashes'] ?? []) as $file => $h) {
    $file = basename((string) $file);
    $h = strtolower(preg_replace('/[^a-f0-9]/i', '', (string) $h));
    if (strlen($h) === 64) {
        $hashes[$file] = $h;
    }
}

$env = [];
if (isset($in['env']) && is_array($in['env'])) {
    $env['vm']            = !empty($in['env']['vm']);
    $env['vm_reason']     = (string) ($in['env']['vm_reason'] ?? '');
    $env['remote']        = !empty($in['env']['remote']);
    $env['remote_reason'] = (string) ($in['env']['remote_reason'] ?? '');
    $env['debugger']      = !empty($in['env']['debugger']);
}

$sigs = [];
if (isset($in['sigs']) && is_array($in['sigs'])) {
    foreach ($in['sigs'] as $file => $s) {
        if (is_array($s)) {
            $sigs[basename((string) $file)] = ['v' => !empty($s['v']), 's' => (string) ($s['s'] ?? '')];
        }
    }
}

$platform = (isset($in['platform']) && $in['platform'] === 'mac') ? 'mac' : 'windows';
$eval     = attestation_manager::evaluate($version, $hashes, $env, $sigs, $platform);
$attestid = attestation_manager::record((int) $n->userid, 'nonce-verify', $version, $eval, $hashes);
nonce::complete((int) $n->id, $eval['verdict'], $attestid);

echo json_encode(['verdict' => $eval['verdict']]);
