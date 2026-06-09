<?php
defined('MOODLE_INTERNAL') || die();

if ($hassiteconfig) {
    $settings = new admin_settingpage('local_sebfix', get_string('pluginname', 'local_sebfix'));
    $ADMIN->add('localplugins', $settings);

    $settings->add(new admin_setting_heading('local_sebfix/hdr_attest',
        get_string('hdr_attest', 'local_sebfix'),
        get_string('hdr_attest_desc', 'local_sebfix')));

    // R-1 — exiger une attestation verificator propre avant d'émettre la config.
    $settings->add(new admin_setting_configcheckbox('local_sebfix/require_attestation',
        get_string('require_attestation', 'local_sebfix'),
        get_string('require_attestation_desc', 'local_sebfix'), 1));

    // Contrôle principal : signature Authenticode (version-proof, zéro maintenance).
    $settings->add(new admin_setting_configcheckbox('local_sebfix/verify_signature',
        get_string('verify_signature', 'local_sebfix'),
        get_string('verify_signature_desc', 'local_sebfix'), 1));

    $settings->add(new admin_setting_configtext('local_sebfix/expected_signer',
        get_string('expected_signer', 'local_sebfix'),
        get_string('expected_signer_desc', 'local_sebfix'), 'ETH', PARAM_TEXT));

    // macOS : SEB est signé "Developer ID Application: Daniel Schneider", Team ID
    // 6F38DNSC7X (≠ "ETH"). On épingle donc le Team ID, stable et propre au projet.
    $settings->add(new admin_setting_configtext('local_sebfix/expected_signer_mac',
        get_string('expected_signer_mac', 'local_sebfix'),
        get_string('expected_signer_mac_desc', 'local_sebfix'), '6F38DNSC7X', PARAM_TEXT));

    // Hash baseline : optionnel (épingler une version précise).
    $settings->add(new admin_setting_configcheckbox('local_sebfix/verify_hashes',
        get_string('verify_hashes', 'local_sebfix'),
        get_string('verify_hashes_desc', 'local_sebfix'), 0));

    $settings->add(new admin_setting_heading('local_sebfix/hdr_bind',
        get_string('hdr_bind', 'local_sebfix'), ''));

    // R-2 — binding IP (seule liaison stable lancement <-> récupération).
    $settings->add(new admin_setting_configcheckbox('local_sebfix/bind_ip',
        get_string('bind_ip', 'local_sebfix'),
        get_string('bind_ip_desc', 'local_sebfix'), 1));

    // Exiger que la récupération de config vienne d'un client SEB (pas navigateur).
    $settings->add(new admin_setting_configcheckbox('local_sebfix/require_seb_client',
        get_string('require_seb_client', 'local_sebfix'),
        get_string('require_seb_client_desc', 'local_sebfix'), 1));

    $settings->add(new admin_setting_heading('local_sebfix/hdr_downloads',
        get_string('hdr_downloads', 'local_sebfix'),
        get_string('hdr_downloads_desc', 'local_sebfix')));

    // SEB : lien "dernière version" officielle, choisi selon l'OS de l'étudiant.
    // (pas de version épinglée : pointe toujours la release courante d'ETH.)
    $settings->add(new admin_setting_configtext('local_sebfix/seb_url_win',
        get_string('seb_url_win', 'local_sebfix'),
        get_string('seb_url_win_desc', 'local_sebfix'),
        'https://github.com/SafeExamBrowser/seb-win-refactoring/releases/latest', PARAM_URL));
    $settings->add(new admin_setting_configtext('local_sebfix/seb_url_mac',
        get_string('seb_url_mac', 'local_sebfix'),
        get_string('seb_url_mac_desc', 'local_sebfix'),
        'https://github.com/SafeExamBrowser/seb-mac/releases/latest', PARAM_URL));

    // Verificator par OS (vide => endpoint local download.php, exe ou .app).
    $settings->add(new admin_setting_configtext('local_sebfix/verificator_url_win',
        get_string('verificator_url_win', 'local_sebfix'),
        get_string('verificator_url_win_desc', 'local_sebfix'), '', PARAM_URL));
    $settings->add(new admin_setting_configtext('local_sebfix/verificator_url_mac',
        get_string('verificator_url_mac', 'local_sebfix'),
        get_string('verificator_url_mac_desc', 'local_sebfix'), '', PARAM_URL));

    $settings->add(new admin_setting_heading('local_sebfix/hdr_continuous',
        get_string('hdr_continuous', 'local_sebfix'),
        get_string('hdr_continuous_desc', 'local_sebfix')));

    // TTL d'attestation (s) — court : ferme la fenêtre "atteste propre puis crack".
    $settings->add(new admin_setting_configtext('local_sebfix/attest_ttl',
        get_string('attest_ttl', 'local_sebfix'),
        get_string('attest_ttl_desc', 'local_sebfix'), '30', PARAM_INT));

    // Trou de heartbeat max (s) avant invalidation de session.
    $settings->add(new admin_setting_configtext('local_sebfix/heartbeat_maxgap',
        get_string('heartbeat_maxgap', 'local_sebfix'),
        get_string('heartbeat_maxgap_desc', 'local_sebfix'), '10', PARAM_INT));
}
