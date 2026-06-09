<?php
$string['pluginname'] = 'SEB Fix (hardened)';

// Settings.
$string['hdr_attest'] = 'Binary attestation (R-1)';
$string['hdr_attest_desc'] = 'Require proof, from seb-win-verificator, that the workstation runs unmodified SEB binaries before any exam config is issued. This is the strongest single lever against SEBPatch.';
$string['require_attestation'] = 'Require clean attestation';
$string['require_attestation_desc'] = 'Refuse to issue exam config unless a fresh, clean verificator attestation exists for the student.';
$string['verify_signature'] = 'Verify SEB code signature (recommended)';
$string['verify_signature_desc'] = 'Primary, version-proof check: every SEB binary must carry a valid Authenticode signature from the expected publisher. Any official SEB release passes — no per-version baseline to maintain. A patched SEB loses the signature → blocked.';
$string['expected_signer'] = 'Expected code signer';
$string['expected_signer_desc'] = 'Substring expected in the SEB binaries\' signing certificate subject (e.g. "ETH"). The verificator reports the actual signer; this is what it must contain.';
$string['expected_signer_mac'] = 'Expected code signer (macOS)';
$string['expected_signer_mac_desc'] = 'macOS SEB is signed under "Developer ID Application: Daniel Schneider", Apple Team ID 6F38DNSC7X (not "ETH"). Pin the Team ID — stable and specific to the SEB project.';
$string['verify_hashes'] = 'Also pin exact hashes (optional)';
$string['verify_hashes_desc'] = 'Additionally require binaries to match a known-good hash baseline for the reported version (knownhashes/<version>.json). Off by default — signature checking already covers updates.';
$string['hdr_bind'] = 'Launch token binding (R-2/R-3)';
$string['bind_ip'] = 'Bind token to source IP';
$string['bind_ip_desc'] = 'Reject config retrieval if the source IP differs from the launch (same machine check).';
$string['require_seb_client'] = 'Require SEB client for config retrieval';
$string['require_seb_client_desc'] = 'Reject config retrieval unless the request comes from a Safe Exam Browser client (not a normal browser). Launch happens in the browser, config retrieval in SEB — so we check the SEB User-Agent at retrieval, we do not compare it to the launch.';

// Downloads (two separate installs).
$string['hdr_downloads'] = 'Student downloads';
$string['hdr_downloads_desc'] = 'Two separate installers shown on the launch page: the official Safe Exam Browser, and the workstation verificator (kept separate — SEB is never modified).';
$string['seb_url_win'] = 'SEB latest — Windows';
$string['seb_url_win_desc'] = 'Link to the latest official SEB for Windows (default: GitHub releases/latest — always current, no version to update).';
$string['seb_url_mac'] = 'SEB latest — macOS';
$string['seb_url_mac_desc'] = 'Link to the latest official SEB for macOS (default: GitHub releases/latest).';
$string['verificator_url_win'] = 'Verificator URL — Windows';
$string['verificator_url_win_desc'] = 'Windows verificator (.exe). Leave empty to serve the bundled one via download.php.';
$string['verificator_url_mac'] = 'Verificator URL — macOS';
$string['verificator_url_mac_desc'] = 'macOS verificator (.app, ideally signed+notarised). Leave empty to serve the CI-built one via download.php?os=mac.';
$string['dl_seb'] = '1. Install Safe Exam Browser';
$string['dl_verificator'] = '2. Install the workstation verificator';
$string['dl_intro'] = 'First time on this workstation? Install both, once:';

// Continuous control (R-3).
$string['hdr_continuous'] = 'Continuous control (R-3)';
$string['hdr_continuous_desc'] = 'Close the gap where a client that already obtained config keeps running: short attestation lifetime + heartbeat that re-validates and revokes the session.';
$string['attest_ttl'] = 'Attestation lifetime (seconds)';
$string['attest_ttl_desc'] = 'How long a clean attestation stays valid. Short (e.g. 30s) so the workstation must (re)attest right before launch and keep re-attesting during the exam.';
$string['heartbeat_maxgap'] = 'Heartbeat max gap (seconds)';
$string['heartbeat_maxgap_desc'] = 'If no heartbeat arrives within this many seconds, the session is invalidated.';
$string['session_locked'] = 'Exam session invalidated — your workstation no longer passes the integrity check.';

// Launch page.
$string['launch_title'] = 'Launch secured exam';
$string['launch_intro'] = 'Your workstation will be checked, then the exam will open in Safe Exam Browser.';
$string['launch_button'] = 'Launch exam';
$string['launch_checking'] = 'Checking your workstation…';
$string['err_attestation_required'] = 'Your SEB installation has not passed the integrity check (patched binaries or virtual machine detected). The exam cannot open on this workstation.';
$string['err_verifier_timeout'] = 'The workstation verificator did not respond. Make sure it is installed, then try again.';
$string['err_generic'] = 'Could not start the exam. Contact the invigilator.';

// Errors (server-side reason codes; not shown verbatim to the student).
$string['nosecret'] = 'Server HMAC secret missing or too short ($CFG->sebfix_secret).';
$string['notemplate'] = 'No .seb template found for this exam.';
$string['tok_unknown'] = 'Unknown token.';
$string['tok_expired'] = 'Token expired.';
$string['tok_consumed'] = 'Token already used.';
$string['tok_revoked'] = 'Token revoked.';
$string['tok_issued'] = 'Token in unexpected state.';
$string['tok_badsig'] = 'Token signature mismatch.';
$string['tok_bind_ip'] = 'Source IP does not match launch.';
$string['tok_not_seb'] = 'Config retrieval did not come from a SEB client.';
$string['tok_noattest'] = 'No attestation bound to token.';
$string['tok_attest_stale'] = 'Attestation missing, tampered, or stale.';
$string['hb_unknown'] = 'Unknown heartbeat session.';

// Task.
$string['task_sweep'] = 'Flag silent SEB exam sessions';
