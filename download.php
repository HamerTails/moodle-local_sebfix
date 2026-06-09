<?php
/**
 * Sert le verificator en .exe (cible du 2e bouton d'installation).
 * L'étudiant double-clique → l'exe s'installe et enregistre sebverify://.
 * Fallback .zip du dossier agent/ si l'exe n'a pas été compilé.
 */
require_once(__DIR__ . '/../../config.php');
require_login();

// macOS : sert le .app (zip) compilé par le CI.
if (optional_param('os', '', PARAM_ALPHA) === 'mac') {
    $maczip = $CFG->dirroot . '/local/sebfix/agent/mac/build/SebVerificator-app.zip';
    if (is_file($maczip)) {
        header('Content-Type: application/zip');
        header('Content-Disposition: attachment; filename="SebVerificator-mac.zip"');
        header('Content-Length: ' . filesize($maczip));
        header('Cache-Control: no-store');
        readfile($maczip);
        exit;
    }
    throw new \moodle_exception('notemplate', 'local_sebfix');
}

$exe = $CFG->dirroot . '/local/sebfix/agent/verificator.exe';

if (is_file($exe)) {
    header('Content-Type: application/vnd.microsoft.portable-executable');
    header('Content-Disposition: attachment; filename="verificator.exe"');
    header('Content-Length: ' . filesize($exe));
    header('Cache-Control: no-store');
    readfile($exe);
    exit;
}

// Fallback : zip du dossier agent/.
$dir = $CFG->dirroot . '/local/sebfix/agent';
$files = is_dir($dir) ? glob($dir . '/*') : [];
if (!$files) {
    throw new \moodle_exception('notemplate', 'local_sebfix');
}
$tmp = tempnam(sys_get_temp_dir(), 'sebverif');
$zip = new ZipArchive();
$zip->open($tmp, ZipArchive::CREATE | ZipArchive::OVERWRITE);
foreach ($files as $f) {
    if (is_file($f)) {
        $zip->addFile($f, basename($f));
    }
}
$zip->close();
header('Content-Type: application/zip');
header('Content-Disposition: attachment; filename="sebfix-verificator.zip"');
header('Content-Length: ' . filesize($tmp));
readfile($tmp);
@unlink($tmp);
