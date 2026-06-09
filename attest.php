<?php
/**
 * Endpoint d'attestation (R-1).
 *
 * Reçoit le résultat de seb-win-verificator depuis le poste étudiant (via un
 * petit agent / script GPO lancé juste avant l'examen) et l'enregistre.
 *
 * POST JSON attendu :
 * {
 *   "sebversion": "3.10.1.864",
 *   "machineid":  "<uuid poste>",
 *   "hashes": {
 *     "SafeExamBrowser.Client.exe": "<sha256>",
 *     "SafeExamBrowser.exe": "<sha256>",
 *     ...
 *   }
 * }
 *
 * L'utilisateur doit être authentifié Moodle (session/cookie ou token WS) :
 * l'attestation est liée à SON compte, c'est ce qui la rattache au lancement.
 */

require_once(__DIR__ . '/../../config.php');

use local_sebfix\attestation_manager;
use local_sebfix\security;

require_login(null, false);
require_sesskey(); // anti-CSRF : l'agent passe le sesskey de la session de l'étudiant

header('Content-Type: application/json');

$raw = file_get_contents('php://input');
$in  = json_decode($raw, true);
// Besoin de hashs OU de signatures (macOS n'envoie que des signatures).
if (!is_array($in) || empty($in['sebversion']) || (empty($in['hashes']) && empty($in['sigs']))) {
    http_response_code(400);
    echo json_encode(['error' => 'bad_request']);
    exit;
}

$version   = (string) $in['sebversion'];
$machineid = (string) ($in['machineid'] ?? 'unknown');
$hashes    = [];
foreach ((array) ($in['hashes'] ?? []) as $file => $h) {
    // Normalise : nom de fichier seul, hash hex 64.
    $file = basename((string) $file);
    $h    = strtolower(preg_replace('/[^a-f0-9]/i', '', (string) $h));
    if (strlen($h) === 64) {
        $hashes[$file] = $h;
    }
}

// Signaux d'environnement remontés par l'agent (détection indépendante de SEB).
$env = [];
if (isset($in['env']) && is_array($in['env'])) {
    $env['vm']            = !empty($in['env']['vm']);
    $env['vm_reason']     = (string) ($in['env']['vm_reason'] ?? '');
    $env['remote']        = !empty($in['env']['remote']);
    $env['remote_reason'] = (string) ($in['env']['remote_reason'] ?? '');
    $env['debugger']      = !empty($in['env']['debugger']);
}

// Signatures Authenticode par fichier : { "file": {"v":true,"s":"CN=...ETH..."} }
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
$attestid = attestation_manager::record($USER->id, $machineid, $version, $eval, $hashes);

// On NE révèle PAS quels fichiers ont divergé (éviterait de guider l'attaquant).
// L'étudiant voit clean/tampered ; le détail reste côté serveur pour l'examinateur.
echo json_encode([
    'attestid' => $attestid,
    'verdict'  => $eval['verdict'],
    'ttl'      => attestation_manager::ttl(),
]);
