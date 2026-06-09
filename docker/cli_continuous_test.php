<?php
// Test du contrôle CONTINU : session valide tant que ré-attestation clean+fraîche
// + heartbeat vivant ; invalidation (revoke + kill) sinon.
define('CLI_SCRIPT', true);
require('/opt/bitnami/moodle/config.php');
global $DB, $CFG;

$PASS = 0; $FAIL = 0;
function ok($c, $l){ global $PASS,$FAIL; if($c){$PASS++;echo "  PASS  $l\n";}else{$FAIL++;echo "  FAIL  $l\n";} }

$AM='\local_sebfix\attestation_manager'; $TM='\local_sebfix\token_manager';
$HM='\local_sebfix\heartbeat_manager'; $SE='\local_sebfix\session';

$clean = json_decode(file_get_contents($CFG->dirroot.'/local/sebfix/knownhashes/3.10.1.864.json'), true);
unset($clean['_comment']);
$patched = $clean; $patched['SafeExamBrowser.Client.exe']='85bfe3b288af5dd67771a27016feb629c9596cb79fbdb86ef2bce445f8f723fc';

$uid = 2; $cmid = 1;
$bind = ['ip'=>'10.0.0.5','ja3'=>'','ua'=>'SEB 3.10.1.864 (WIN)','fp'=>str_repeat('a',64)];
$live = ['ip'=>'10.0.0.5','ja3'=>'','ua'=>'SEB 3.10.1.864 (WIN)'];

function open_session($AM,$TM,$HM,$uid,$cmid,$bind,$live,$hashes,$ver='3.10.1.864'){
  $ev=$AM::evaluate($ver,$hashes);
  $aid=$AM::record($uid,'m','3.10.1.864',$ev,$hashes);
  [$raw,$rec]=$TM::issue($cmid,$uid,$bind,$aid);
  $TM::consume($raw,$live);
  $HM::arm((int)$rec->id);
  return (int)$rec->id;
}

echo "== Session ouverte, poste propre ==\n";
$t1=open_session($AM,$TM,$HM,$uid,$cmid,$bind,$live,$clean);
$tok=$DB->get_record('local_sebfix_token',['id'=>$t1]);
ok($SE::validate($tok)['valid']===true, "session propre => valide");
$b=$HM::beat($t1); ok($b['kill']===0 && $b['valid'], "battement => kill=0");

echo "\n== Ré-attestation TAMPERED en cours de session (crack à chaud) ==\n";
$AM::record($uid,'m','3.10.1.864',$AM::evaluate('3.10.1.864',$patched),$patched); // nouvelle attestation tampered
$tok=$DB->get_record('local_sebfix_token',['id'=>$t1]);
$v=$SE::validate($tok); ok(!$v['valid'] && $v['reason']==='attestation_tampered', "validate => invalide [{$v['reason']}]");
$b=$HM::beat($t1); ok($b['kill']===1, "battement => kill=1 (page se verrouille)");
ok($DB->get_field('local_sebfix_token','status',['id'=>$t1])==='revoked', "token RÉVOQUÉ");

echo "\n== Trou de heartbeat (poste qui coupe le ping) ==\n";
$t2=open_session($AM,$TM,$HM,$uid,$cmid,$bind,$live,$clean);
$DB->set_field('local_sebfix_heartbeat','lastbeat', time()-99, ['tokenid'=>$t2]);
$tok=$DB->get_record('local_sebfix_token',['id'=>$t2]);
$v=$SE::validate($tok); ok(!$v['valid'] && $v['reason']==='heartbeat_gap', "validate => invalide [{$v['reason']}]");
$n=$HM::sweep(); ok($DB->get_field('local_sebfix_token','status',['id'=>$t2])==='revoked', "sweep révoque la session muette ($n balayée(s))");

echo "\n== Attestation périmée (ré-attestation arrêtée) ==\n";
$t3=open_session($AM,$TM,$HM,$uid,$cmid,$bind,$live,$clean);
// vieillir toutes les attestations de l'user au-delà du TTL
$DB->execute("UPDATE {local_sebfix_attest} SET createdat = ? WHERE userid = ?", [time()-99999, $uid]);
$tok=$DB->get_record('local_sebfix_token',['id'=>$t3]);
$v=$SE::validate($tok); ok(!$v['valid'] && $v['reason']==='attestation_stale', "validate => invalide [{$v['reason']}]");

echo "\n== TTL effectif lu depuis la config ==\n";
ok($AM::ttl()===30, "attest_ttl = 30s (configuré)");
ok($HM::maxgap()===10, "heartbeat_maxgap = 10s (configuré)");

echo "\n=================================\n  RÉSULTAT : $PASS PASS / $FAIL FAIL\n=================================\n";
exit($FAIL?1:0);
