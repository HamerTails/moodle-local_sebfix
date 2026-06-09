<?php
namespace local_sebfix;

defined('MOODLE_INTERNAL') || die();

/**
 * R-1 — Attestation binaire (le levier principal).
 *
 * Principe : avant qu'un examen s'ouvre, le poste doit prouver que ses binaires
 * SEB matchent une base connue-bonne. seb-win-verificator (officiel ETH Zurich)
 * calcule les hashs des DLL/EXE ; un agent/GPO les POST sur attest.php ; on
 * compare à knownhashes/<version>.json. SEBPatch modifie 5 fichiers => au moins
 * un hash diverge => verdict "tampered" => pas de config émise.
 *
 * Honnêteté modèle de menace : un attaquant qui patche AUSSI le verificator
 * (ou rejoue une attestation propre) passe. On ne prétend pas l'arrêter — on
 * élimine l'attaquant paresseux (qui = 99% du flux, cf. rapport §8.3) et on
 * crée une trace serveur pour les autres.
 */
class attestation_manager {

    /** Durée de validité par défaut d'une attestation (s) si non configurée. */
    const TTL_DEFAULT = 30;

    /** TTL effectif (configurable). Court par design : l'étudiant ne peut pas
     *  attester propre puis cracker avant l'ouverture ; et en cours de session
     *  l'attestation doit être ré-émise régulièrement (ré-attestation continue). */
    public static function ttl(): int {
        $t = (int) get_config('local_sebfix', 'attest_ttl');
        return $t > 0 ? $t : self::TTL_DEFAULT;
    }

    /** Charge la base connue-bonne pour une version SEB. */
    private static function known(string $version): array {
        global $CFG;
        $version = preg_replace('/[^0-9.]/', '', $version);
        $file = $CFG->dirroot . '/local/sebfix/knownhashes/' . $version . '.json';
        if (!is_readable($file)) {
            return [];
        }
        $data = json_decode(file_get_contents($file), true);
        if (!is_array($data)) {
            return [];
        }
        // Ignore les clés méta (_comment, etc.) : ce ne sont pas des fichiers.
        foreach (array_keys($data) as $k) {
            if (is_string($k) && strlen($k) && $k[0] === '_') {
                unset($data[$k]);
            }
        }
        return $data;
    }

    /** Liste de hashs explicitement bannis (cracks connus) — signal bonus. */
    private static function blocklist(): array {
        global $CFG;
        $file = $CFG->dirroot . '/local/sebfix/knownhashes/blocklist.json';
        if (!is_readable($file)) {
            return [];
        }
        $data = json_decode(file_get_contents($file), true);
        return is_array($data) ? array_map('strtolower', $data) : [];
    }

    /** Fichiers SEB critiques suivis (indépendant de la version). */
    const FILES = [
        'SafeExamBrowser.Client.exe', 'SafeExamBrowser.exe', 'SafeExamBrowser.Monitoring.dll',
        'SafeExamBrowser.Configuration.dll', 'SafeExamBrowser.UserInterface.Desktop.dll',
        'SafeExamBrowser.WindowsApi.dll',
    ];

    /**
     * Évalue une attestation. Contrôle PRINCIPAL = signature Authenticode (ETH),
     * version-proof : aucune baseline à maintenir quand SEB se met à jour.
     *  - $sigs : ['SafeExamBrowser.exe' => ['v'=>true, 's'=>'CN=...ETH...'], ...]
     *  - blocklist (hashs de cracks connus) : toujours active, bonus.
     *  - hash baseline : optionnelle (verify_hashes), pour épingler une version.
     *  - env (VM/RDP) : toujours décisif.
     * @return array{verdict:string, detail:array}
     */
    public static function evaluate(string $version, array $hashes, array $env = [], array $sigs = [], string $platform = 'windows'): array {
        $detail = [];
        $bad = false;

        // 1. Blocklist des cracks connus (toujours).
        $block = self::blocklist();
        $blocked = [];
        foreach ($hashes as $file => $h) {
            if (in_array(strtolower($h), $block, true)) {
                $blocked[] = $file;
            }
        }
        if ($blocked) { $detail['blocked'] = $blocked; $bad = true; }

        // 2. Signature = contrôle principal (version-proof). Composants signés
        //    attendus selon la plateforme : Windows = 6 binaires ; macOS = le
        //    bundle .app unique (signé ETH via codesign).
        if (get_config('local_sebfix', 'verify_signature')) {
            // Signataire attendu PAR PLATEFORME : Windows = cert ETH ; macOS = Team
            // ID Apple du projet SEB (6F38DNSC7X, signé "Daniel Schneider").
            if ($platform === 'mac') {
                $expected = (string) (get_config('local_sebfix', 'expected_signer_mac') ?: '6F38DNSC7X');
                $components = ['Safe Exam Browser.app'];
            } else {
                $expected = (string) (get_config('local_sebfix', 'expected_signer') ?: 'ETH');
                $components = self::FILES;
            }
            $sigfail = [];
            foreach ($components as $f) {
                $s = $sigs[$f] ?? null;
                if (!$s || empty($s['v'])) {
                    $sigfail[] = ['file' => $f, 'reason' => 'unsigned_or_invalid'];
                    continue;
                }
                if (stripos((string) ($s['s'] ?? ''), $expected) === false) {
                    $sigfail[] = ['file' => $f, 'reason' => 'wrong_signer', 'signer' => substr((string) ($s['s'] ?? ''), 0, 120)];
                }
            }
            if ($sigfail) { $detail['signature'] = $sigfail; $bad = true; }
        }

        // 3. Hash baseline : optionnel (épinglage d'une version précise) — Windows
        //    seulement (la baseline est nommée par binaire Windows).
        if ($platform !== 'mac' && get_config('local_sebfix', 'verify_hashes')) {
            $known = self::known($version);
            if (empty($known)) {
                $detail['hash'] = ['no_baseline_for_version' => $version];
            } else {
                $mismatch = [];
                foreach ($known as $file => $goodhash) {
                    $got = strtolower($hashes[$file] ?? '');
                    if ($got === '' || !security::equals($got, strtolower($goodhash))) {
                        $mismatch[] = ['file' => $file, 'reason' => $got === '' ? 'missing' : 'hash_mismatch'];
                    }
                }
                if ($mismatch) { $detail['mismatch'] = $mismatch; $bad = true; }
            }
        }

        // 4. Environnement (VM/RDP/debugger) — toujours décisif.
        $envflags = self::eval_env($env);
        if ($envflags) { $detail['env'] = $envflags; $bad = true; }

        return ['verdict' => $bad ? 'tampered' : 'clean', 'detail' => $detail];
    }

    /** Normalise les signaux d'environnement remontés par l'agent. */
    private static function eval_env(array $env): array {
        $flags = [];
        if (!empty($env['vm'])) {
            $flags[] = 'vm:' . substr((string) ($env['vm_reason'] ?? 'detected'), 0, 120);
        }
        if (!empty($env['remote'])) {
            $flags[] = 'remote_session:' . substr((string) ($env['remote_reason'] ?? '1'), 0, 60);
        }
        if (!empty($env['debugger'])) {
            $flags[] = 'debugger';
        }
        return $flags;
    }

    /** Persiste une attestation et renvoie son id. */
    public static function record(int $userid, string $machineid, string $version, array $eval, array $hashes): int {
        global $DB;
        $rec = (object) [
            'userid'    => $userid,
            'machineid' => substr($machineid, 0, 64),
            'sebversion'=> substr($version, 0, 32),
            'verdict'   => $eval['verdict'],
            'digest'    => hash('sha256', json_encode($hashes)),
            'detail'    => json_encode($eval['detail']),
            'ip'        => security::client_ip(),
            'createdat' => time(),
        ];
        return (int) $DB->insert_record('local_sebfix_attest', $rec);
    }

    /** Dernière attestation CLEAN et fraîche pour cet utilisateur, ou null. */
    public static function latest_clean(int $userid): ?\stdClass {
        global $DB;
        $cutoff = time() - self::ttl();
        $rows = $DB->get_records_select(
            'local_sebfix_attest',
            "userid = :uid AND verdict = 'clean' AND createdat >= :cut",
            ['uid' => $userid, 'cut' => $cutoff],
            'createdat DESC', '*', 0, 1
        );
        return $rows ? reset($rows) : null;
    }

    /** Dernière attestation pour cet utilisateur, TOUT verdict confondu, ou null.
     *  Sert à la validation continue : si une ré-attestation récente est
     *  'tampered', la session doit tomber même si une 'clean' plus ancienne existe. */
    public static function latest_for_user(int $userid): ?\stdClass {
        global $DB;
        $rows = $DB->get_records_select(
            'local_sebfix_attest',
            "userid = :uid",
            ['uid' => $userid],
            'createdat DESC', '*', 0, 1
        );
        return $rows ? reset($rows) : null;
    }
}
