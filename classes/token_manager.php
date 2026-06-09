<?php
namespace local_sebfix;

defined('MOODLE_INTERNAL') || die();

/**
 * R-2 + R-3 — Token de lancement court, lié au poste, à usage unique.
 *
 * Différences vs le local/sebfix d'origine (cf. rapport §6, finding F-2) :
 *  - TTL 60 s au lieu de ~5-10 min (réduit la fenêtre de replay).
 *  - Le token est lié à IP + JA3 + UA + fingerprint + attestation (binding).
 *  - Le token est à USAGE UNIQUE : consommé à la première récupération de config.
 *  - Le token est stocké hashé en base => révocable, traçable.
 *
 * Ce que ça ne corrige pas : un SEB patché qui passe l'attestation (rejeu) et
 * dont le poste a la bonne IP/UA récupère quand même la config. Le binding élève
 * le coût, il ne ferme pas le trou structurel — voir README §"Modèle de menace".
 */
class token_manager {

    /** Fenêtre de validité du token (s). */
    const TTL = 60;

    /**
     * Émet un token au moment du clic "Lancer l'examen" (depuis launch.php).
     * Renvoie [tokenbrut, record]. Le token brut part dans l'URL sebs://, le
     * record (avec tokenhash) est persisté.
     */
    public static function issue(int $cmid, int $userid, array $bind, ?int $attestid): array {
        global $DB;

        $now   = time();
        $nonce = bin2hex(random_bytes(16));
        $exp   = $now + self::TTL;

        $claims = [
            'cmid'   => $cmid,
            'uid'    => $userid,
            'iat'    => $now,
            'exp'    => $exp,
            'ip'     => $bind['ip']  ?? '',
            'ja3'    => $bind['ja3'] ?? '',
            'ua'     => $bind['ua']  ?? '',
            'fp'     => $bind['fp']  ?? '',
            'attest' => (string) ($attestid ?? ''),
            'nonce'  => $nonce,
        ];
        $sig = security::sign($claims);

        // Token brut transporté = nonce.sig (le reste est reconstruit côté serveur
        // depuis la base via le tokenhash, donc pas besoin de tout mettre dans l'URL).
        $raw  = $nonce . '.' . $sig;
        $hash = hash('sha256', $raw);

        $rec = (object) [
            'tokenhash' => $hash,
            'cmid'      => $cmid,
            'userid'    => $userid,
            'issuedat'  => $now,
            'expiresat' => $exp,
            'bind_ip'   => $bind['ip']  ?? null,
            'bind_ja3'  => $bind['ja3'] ?? null,
            'bind_ua'   => $bind['ua']  ?? null,
            'bind_fp'   => $bind['fp']  ?? null,
            'attestid'  => $attestid,
            'status'    => 'issued',
        ];
        $rec->id = $DB->insert_record('local_sebfix_token', $rec);

        return [$raw, $rec];
    }

    /**
     * Valide et CONSOMME un token à la récupération de config (config_token.php).
     * Retourne le record si tout est bon, sinon lève moodle_exception avec un
     * code de refus précis (pour journalisation, pas pour fuite à l'attaquant).
     *
     * @param string $raw token brut reçu
     * @param array  $live liaisons observées à CET instant (ip/ja3/ua)
     */
    public static function consume(string $raw, array $live): \stdClass {
        global $DB;

        $hash = hash('sha256', $raw);
        $rec = $DB->get_record('local_sebfix_token', ['tokenhash' => $hash]);
        if (!$rec) {
            throw new \moodle_exception('tok_unknown', 'local_sebfix');
        }

        $now = time();

        // 1. Statut / usage unique.
        if ($rec->status !== 'issued') {
            throw new \moodle_exception('tok_' . $rec->status, 'local_sebfix'); // consumed|expired|revoked
        }

        // 2. Expiration (TTL court).
        if ($now > (int) $rec->expiresat) {
            $DB->set_field('local_sebfix_token', 'status', 'expired', ['id' => $rec->id]);
            throw new \moodle_exception('tok_expired', 'local_sebfix');
        }

        // 3. Re-vérification de la signature (défense en profondeur : la base
        //    pourrait être altérée ; le HMAC, non, sans le secret serveur).
        [$nonce, $sig] = array_pad(explode('.', $raw, 2), 2, '');
        $expectsig = security::sign([
            'cmid' => $rec->cmid, 'uid' => $rec->userid,
            'iat'  => $rec->issuedat, 'exp' => $rec->expiresat,
            'ip'   => (string) $rec->bind_ip,  'ja3' => (string) $rec->bind_ja3,
            'ua'   => (string) $rec->bind_ua,  'fp'  => (string) $rec->bind_fp,
            'attest' => (string) ($rec->attestid ?? ''), 'nonce' => $nonce,
        ]);
        if (!security::equals($sig, $expectsig)) {
            throw new \moodle_exception('tok_badsig', 'local_sebfix');
        }

        // 4. Binding IP : même MACHINE entre lancement et récupération.
        //    (Seule liaison stable : lancement et fetch partent du même poste.)
        self::assert_bind('ip', $rec->bind_ip, $live['ip'] ?? '');

        // 4b. Le client qui récupère la config doit être SEB — PAS le navigateur.
        //     On ne compare donc pas au UA du lancement (navigateur != SEB) : on
        //     exige que le fetch ressemble à un client SEB. bind_ua/bind_ja3 du
        //     lancement restent stockés pour le forensic, mais ne sont pas
        //     comparés par égalité (ce serait structurellement toujours faux).
        if (get_config('local_sebfix', 'require_seb_client')) {
            $ua = $live['ua'] ?? '';
            $isseb = (stripos($ua, 'SEB') === 0) || (stripos($ua, 'SafeExamBrowser') !== false);
            if (!$isseb) {
                throw new \moodle_exception('tok_not_seb', 'local_sebfix');
            }
        }

        // 5. Attestation toujours valide (R-1) au moment de consommer.
        if (get_config('local_sebfix', 'require_attestation')) {
            if (empty($rec->attestid)) {
                throw new \moodle_exception('tok_noattest', 'local_sebfix');
            }
            $att = $DB->get_record('local_sebfix_attest', ['id' => $rec->attestid]);
            $ttlok = $att && ($now - (int) $att->createdat) <= attestation_manager::ttl();
            if (!$att || $att->verdict !== 'clean' || !$ttlok) {
                throw new \moodle_exception('tok_attest_stale', 'local_sebfix');
            }
        }

        // OK — consommation atomique (usage unique).
        $DB->set_field('local_sebfix_token', 'status', 'consumed', ['id' => $rec->id]);
        $DB->set_field('local_sebfix_token', 'consumedat', $now, ['id' => $rec->id]);

        return $rec;
    }

    /** Compare une liaison attendue vs observée, si la liaison est configurée. */
    private static function assert_bind(string $name, ?string $expected, string $live): void {
        // Liaison non capturée au lancement (ex: JA3 absent car pas de proxy JA3) => on n'impose pas.
        if ($expected === null || $expected === '') {
            return;
        }
        $strict = get_config('local_sebfix', 'bind_' . $name); // bool admin setting
        if ($strict && !security::equals($expected, $live)) {
            throw new \moodle_exception('tok_bind_' . $name, 'local_sebfix');
        }
    }
}
