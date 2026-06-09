<?php
/**
 * Page de lancement d'examen — MODÈLE A (vérification déclenchée au clic).
 *
 * Déroulé :
 *  1. clic "Lancer l'examen" → on émet un NONCE lié à (user, cmid) et on renvoie
 *     un lien `sebverify://check?nonce=…` au navigateur.
 *  2. le navigateur déclenche ce lien → le verificator local (enregistré au schéma
 *     sebverify://) s'exécute : hash SEB + check VM/RDP → POST sur attest_nonce.php
 *     avec le nonce.
 *  3. la page POLL launch.php?poll=1&nonce=… : tant que pending on attend ; sur
 *     `clean` on émet le token et on renvoie le lien seb:// (SEB s'ouvre) ; sur
 *     `tampered`/timeout on bloque.
 *
 * Aucune attestation "pré-existante" requise : c'est le clic qui déclenche la
 * vérification, en live.
 */

require_once(__DIR__ . '/../../config.php');

use local_sebfix\security;
use local_sebfix\token_manager;
use local_sebfix\nonce;

$cmid = required_param('cmid', PARAM_INT);

$cm = get_coursemodule_from_id('', $cmid, 0, false, MUST_EXIST);
$course = get_course($cm->course);
require_login($course, false, $cm);
$context = context_module::instance($cm->id);

$PAGE->set_url(new moodle_url('/local/sebfix/launch.php', ['cmid' => $cmid]));
$PAGE->set_context($context);
$PAGE->set_cm($cm, $course);
$PAGE->set_title(get_string('launch_title', 'local_sebfix'));
$PAGE->set_heading($course->fullname);

// --- Étape 1 : émettre un nonce + le lien sebverify:// ---
if (optional_param('issue', 0, PARAM_BOOL) && confirm_sesskey()) {
    header('Content-Type: application/json');
    [$raw, $n] = nonce::create((int) $USER->id, (int) $cm->id);
    $verify = 'sebverify://check?nonce=' . $raw
            . '&cmid=' . (int) $cm->id
            . '&base=' . rawurlencode($CFG->wwwroot);
    echo json_encode(['verify_url' => $verify, 'nonce' => $raw, 'ttl' => nonce::TTL]);
    exit;
}

// --- Étape 3 : poll du résultat de la vérification ---
if (optional_param('poll', 0, PARAM_BOOL) && confirm_sesskey()) {
    header('Content-Type: application/json');
    $raw = required_param('nonce', PARAM_ALPHANUM);
    $n = nonce::resolve($raw);
    if (!$n || (int) $n->userid !== (int) $USER->id || (int) $n->cmid !== (int) $cm->id) {
        echo json_encode(['status' => 'error']);
        exit;
    }
    if ($n->status === 'pending') {
        echo json_encode(['status' => time() > (int) $n->expiresat ? 'expired' : 'pending']);
        exit;
    }
    if ($n->status !== 'clean') {
        echo json_encode(['status' => 'tampered']); // tampered|unknown
        exit;
    }

    // clean : on émet le token de lancement, lié à l'attestation fraîche du nonce.
    $fpraw = optional_param('fp', '', PARAM_RAW);
    $bind = [
        'ip'  => security::client_ip(),
        'ja3' => security::client_ja3(),
        'ua'  => security::client_ua(),
        'fp'  => $fpraw !== '' ? security::fingerprint_hash($fpraw) : '',
    ];
    [$tokraw, $rec] = token_manager::issue((int) $cm->id, (int) $USER->id, $bind, (int) $n->attestid);
    $cfgurl = new moodle_url('/local/sebfix/config_token.php', ['id' => $rec->id, 'tok' => $tokraw]);
    $scheme = (stripos($CFG->wwwroot, 'https:') === 0) ? 'sebs:' : 'seb:';
    $sebs   = preg_replace('/^https?:/i', $scheme, $cfgurl->out(false));
    echo json_encode(['status' => 'clean', 'sebs' => $sebs]);
    exit;
}

echo $OUTPUT->header();

$wwwroot = $CFG->wwwroot;
$sesskey = sesskey();

// Deux installs séparés (SEB officiel + verificator), choisis selon l'OS de
// l'étudiant. SEB = lien "dernière version" officielle (pas de version épinglée).
$ua    = $_SERVER['HTTP_USER_AGENT'] ?? '';
$ismac = (stripos($ua, 'Mac') !== false) && (stripos($ua, 'Windows') === false);
if ($ismac) {
    $seburl  = get_config('local_sebfix', 'seb_url_mac') ?: 'https://github.com/SafeExamBrowser/seb-mac/releases/latest';
    $veriurl = get_config('local_sebfix', 'verificator_url_mac') ?: ($CFG->wwwroot . '/local/sebfix/download.php?os=mac');
} else {
    $seburl  = get_config('local_sebfix', 'seb_url_win') ?: 'https://github.com/SafeExamBrowser/seb-win-refactoring/releases/latest';
    $veriurl = get_config('local_sebfix', 'verificator_url_win') ?: ($CFG->wwwroot . '/local/sebfix/download.php');
}

// Nonce généré DÈS le rendu : le clic pourra déclencher sebverify:// tout de
// suite (dans le geste utilisateur), sans fetch async qui ferait bloquer le
// lancement du protocole par le navigateur.
[$noncebrut, $n] = nonce::create((int) $USER->id, (int) $cm->id);
$verifyurl = 'sebverify://check?nonce=' . $noncebrut
           . '&cmid=' . (int) $cm->id
           . '&base=' . rawurlencode($CFG->wwwroot);
?>
<div id="sebfix-prereq" style="margin:0 0 1.5rem;padding:1rem 1.25rem;border:1px solid rgba(0,0,0,.125);border-radius:.5rem">
  <p style="margin:0 0 .5rem;font-weight:600"><?php echo get_string('dl_intro', 'local_sebfix'); ?></p>
  <?php if (!empty($seburl)) { ?>
    <a class="btn btn-outline-secondary" href="<?php echo s($seburl); ?>"><?php echo get_string('dl_seb', 'local_sebfix'); ?></a>
  <?php } if (!empty($veriurl)) { ?>
    <a class="btn btn-outline-secondary" href="<?php echo s($veriurl); ?>"><?php echo get_string('dl_verificator', 'local_sebfix'); ?></a>
  <?php } ?>
</div>
<div id="sebfix-launch" data-cmid="<?php echo $cmid; ?>">
  <p><?php echo get_string('launch_intro', 'local_sebfix'); ?></p>
  <button id="sebfix-go" class="btn btn-primary"><?php echo get_string('launch_button', 'local_sebfix'); ?></button>
  <p id="sebfix-msg" role="status"></p>
</div>
<script>
(function () {
  var WWW = '<?php echo $wwwroot; ?>', CMID = '<?php echo $cmid; ?>', SK = '<?php echo $sesskey; ?>';
  var NONCE = '<?php echo $noncebrut; ?>', VERIFY = '<?php echo $verifyurl; ?>';
  var S_CHECK = '<?php echo get_string('launch_checking', 'local_sebfix'); ?>';
  var S_BLOCK = '<?php echo get_string('err_attestation_required', 'local_sebfix'); ?>';
  var S_TIMEOUT = '<?php echo get_string('err_verifier_timeout', 'local_sebfix'); ?>';
  var S_ERR = '<?php echo get_string('err_generic', 'local_sebfix'); ?>';
  var msg = function (t) { document.getElementById('sebfix-msg').textContent = t; };

  function fingerprint() {
    var parts = [navigator.userAgent, navigator.language, navigator.platform,
      screen.width + 'x' + screen.height + 'x' + (screen.colorDepth || 0),
      Intl.DateTimeFormat().resolvedOptions().timeZone || '', (navigator.hardwareConcurrency || 0)];
    try { var c = document.createElement('canvas'), g = c.getContext('webgl');
      var d = g && g.getExtension('WEBGL_debug_renderer_info');
      if (d) { parts.push(g.getParameter(d.UNMASKED_RENDERER_WEBGL)); } } catch (e) {}
    return parts.join('|');
  }

  // Déclenche le verificator local. Pour un schéma custom, naviguer en top-level
  // (dans le geste) affiche le prompt "Ouvrir SebVerificator ?" de façon fiable
  // et NE quitte PAS la page (donc le poll continue). Fallback iframe au cas où.
  function triggerVerifier(url) {
    try { window.location.href = url; }
    catch (e) {
      var f = document.createElement('iframe');
      f.style.display = 'none'; f.src = url; document.body.appendChild(f);
    }
  }

  function poll(nonce, tries) {
    if (tries <= 0) { msg(S_TIMEOUT); return; }
    var b = new URLSearchParams();
    b.set('poll', '1'); b.set('cmid', CMID); b.set('sesskey', SK);
    b.set('nonce', nonce); b.set('fp', fingerprint());
    fetch(WWW + '/local/sebfix/launch.php', { method: 'POST', body: b, credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (j.status === 'clean') { window.location.href = j.sebs; return; }
        if (j.status === 'tampered') { msg(S_BLOCK); return; }
        if (j.status === 'expired' || j.status === 'error') { msg(S_TIMEOUT); return; }
        setTimeout(function () { poll(nonce, tries - 1); }, 1500); // pending
      })
      .catch(function () { setTimeout(function () { poll(nonce, tries - 1); }, 1500); });
  }

  document.getElementById('sebfix-go').addEventListener('click', function () {
    msg(S_CHECK);
    // Déclenchement SYNCHRONE dans le geste du clic (sinon le navigateur bloque
    // le lancement du protocole). Le nonce est déjà dans la page.
    triggerVerifier(VERIFY);
    poll(NONCE, 40); // ~60 s
  });
})();
</script>
<?php
echo $OUTPUT->footer();
