<?php
/**
 * Test E2E du flux token/attestation/heartbeat contre une vraie instance Moodle.
 * Bootstrap Moodle complet => vrai $DB, vrai cmid de quiz, vraies classes du plugin.
 * Lancé dans le conteneur : php cli_token_test.php
 */
define('CLI_SCRIPT', true);
require('/opt/bitnami/moodle/config.php');
require_once($CFG->libdir . '/clilib.php');
global $DB, $CFG;

$PASS = 0; $FAIL = 0;
function ok($cond, $label) {
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  PASS  $label\n"; }
    else       { $FAIL++; echo "  FAIL  $label\n"; }
}
function expect_refusal(string $wantcode, callable $fn, string $label) {
    try { $fn(); ok(false, "$label (aucune exception levée)"); }
    catch (\moodle_exception $e) { ok($e->errorcode === $wantcode, "$label  [$e->errorcode]"); }
}

// --- Setup : cours + quiz + étudiant via le data generator ---------------
echo "== Setup vrai quiz Moodle ==\n";
$cmid = 0; $studentid = 2; // fallback admin
try {
    require_once($CFG->libdir . '/testing/generator/data_generator.php');
    $gen = new \testing_data_generator();
    $course  = $gen->create_course((object)['fullname' => 'SEB Exam Test', 'shortname' => 'sebexam', 'category' => 1]);
    $student = $gen->create_user(['username' => 'seb_student', 'firstname' => 'Seb', 'lastname' => 'Student']);
    $studentid = (int) $student->id;
    $quizgen = $gen->get_plugin_generator('mod_quiz');
    $quiz = $quizgen->create_instance(['course' => $course->id, 'name' => 'Examen verrouillé SEB']);
    $cmid = (int) $quiz->cmid;
    echo "  cours id={$course->id}, quiz cmid={$cmid}, étudiant id={$studentid}\n";
} catch (\Throwable $t) {
    echo "  (generator indisponible: {$t->getMessage()} — on continue avec cmid={$cmid})\n";
}

// Hashs propres = baseline 3.10.1.864 (depuis le JSON du plugin).
$clean = json_decode(file_get_contents($CFG->dirroot . '/local/sebfix/knownhashes/3.10.1.864.json'), true);
unset($clean['_comment']);
$patched = $clean;
$patched['SafeExamBrowser.Client.exe'] = '85bfe3b288af5dd67771a27016feb629c9596cb79fbdb86ef2bce445f8f723fc'; // SEBPatch v1.9

$AM = '\local_sebfix\attestation_manager';
$TM = '\local_sebfix\token_manager';
$HM = '\local_sebfix\heartbeat_manager';
$CB = '\local_sebfix\config_builder';

// --- R-1 : gate attestation --------------------------------------------
echo "\n== R-1 attestation ==\n";
$ev = $AM::evaluate('3.10.1.864', $clean);
ok($ev['verdict'] === 'clean', "poste propre => clean");
$ev2 = $AM::evaluate('3.10.1.864', $patched);
ok($ev2['verdict'] === 'tampered', "poste SEBPatch v1.9 => tampered");

ok($AM::latest_clean($studentid) === null, "aucune attestation propre au départ => launch bloqué");
$attestid = $AM::record($studentid, 'machine-test', '3.10.1.864', $ev, $clean);
$latest = $AM::latest_clean($studentid);
ok($latest && (int)$latest->id === $attestid, "après attestation clean => latest_clean la retrouve");

// --- R-2/R-3 : cycle de vie du token -----------------------------------
echo "\n== R-2/R-3 token ==\n";
$bind = ['ip' => '10.20.30.40', 'ja3' => '', 'ua' => 'SEB 3.10.1.864 (WIN)', 'fp' => str_repeat('a', 64)];

// Happy path
[$raw, $rec] = $TM::issue($cmid, $studentid, $bind, $attestid);
$got = $TM::consume($raw, ['ip' => '10.20.30.40', 'ja3' => '', 'ua' => 'SEB 3.10.1.864 (WIN)']);
ok((int)$got->id === (int)$rec->id, "happy path : config délivrée");
ok($DB->get_field('local_sebfix_token', 'status', ['id' => $rec->id]) === 'consumed', "token marqué consumed");

// Replay (usage unique)
expect_refusal('tok_consumed', function() use ($TM, $raw, $bind) {
    $TM::consume($raw, ['ip' => $bind['ip'], 'ua' => $bind['ua']]);
}, "replay du même token => refus");

// Mauvaise IP (binding R-2)
[$raw2] = $TM::issue($cmid, $studentid, $bind, $attestid);
expect_refusal('tok_bind_ip', function() use ($TM, $raw2, $bind) {
    $TM::consume($raw2, ['ip' => '9.9.9.9', 'ua' => $bind['ua']]);
}, "IP différente du lancement => refus");

// Mauvais User-Agent (binding R-2)
[$raw3] = $TM::issue($cmid, $studentid, $bind, $attestid);
expect_refusal('tok_bind_ua', function() use ($TM, $raw3, $bind) {
    $TM::consume($raw3, ['ip' => $bind['ip'], 'ua' => 'Mozilla/5.0 navigateur normal']);
}, "User-Agent non-SEB => refus");

// Expiration (TTL 60s) — on force expiresat dans le passé
[$raw4, $rec4] = $TM::issue($cmid, $studentid, $bind, $attestid);
$DB->set_field('local_sebfix_token', 'expiresat', time() - 1, ['id' => $rec4->id]);
expect_refusal('tok_expired', function() use ($TM, $raw4, $bind) {
    $TM::consume($raw4, ['ip' => $bind['ip'], 'ua' => $bind['ua']]);
}, "token expiré => refus");

// Attestation périmée au moment de consommer (R-1 re-check)
[$raw5, $rec5] = $TM::issue($cmid, $studentid, $bind, $attestid);
$DB->set_field('local_sebfix_attest', 'createdat', time() - 99999, ['id' => $attestid]);
expect_refusal('tok_attest_stale', function() use ($TM, $raw5, $bind) {
    $TM::consume($raw5, ['ip' => $bind['ip'], 'ua' => $bind['ua']]);
}, "attestation périmée à la consommation => refus");
$DB->set_field('local_sebfix_attest', 'createdat', time(), ['id' => $attestid]); // restore

// --- R-3 : heartbeat ----------------------------------------------------
echo "\n== R-3 heartbeat ==\n";
$HM::arm((int)$rec->id);
$r1 = $HM::beat((int)$rec->id);
ok($r1['anomaly'] === 0, "battement normal => pas d'anomalie");
// Simule un trou : recule lastbeat de 99s puis bat
$DB->set_field('local_sebfix_heartbeat', 'lastbeat', time() - 99, ['tokenid' => (int)$rec->id]);
$r2 = $HM::beat((int)$rec->id);
ok($r2['anomaly'] === 1, "trou > seuil => session flaggée anomalie");

// --- Fabrication du .seb (R-3 injection BEK + heartbeat URL) ------------
echo "\n== Config .seb ==\n";
$cfg = $CB::build_for_cmid($cmid, (int)$rec->id);
ok(strpos($cfg['body'], '{{SESSION_BEK}}') === false, "BEK de session injecté (placeholder remplacé)");
ok(strpos($cfg['body'], '/local/sebfix/heartbeat.php') !== false, "URL heartbeat injectée dans le .seb");

echo "\n========================================\n";
echo "  RÉSULTAT : $PASS PASS / $FAIL FAIL\n";
echo "========================================\n";
exit($FAIL === 0 ? 0 : 1);
