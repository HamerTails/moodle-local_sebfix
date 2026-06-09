<?php
namespace local_sebfix;

defined('MOODLE_INTERNAL') || die();

/**
 * Primitives crypto + capture d'empreinte réseau.
 *
 * Règle d'or de tout le plugin : aucune comparaison de secret avec ==.
 * On passe systématiquement par hash_equals (constant-time) pour ne pas
 * fuiter via timing le HMAC ou un hash attendu.
 */
class security {

    /** Secret HMAC du serveur. Vit dans config.php ($CFG->sebfix_secret),
     *  PAS dans la base, PAS dans le .seb. Si absent => on refuse de signer. */
    public static function server_secret(): string {
        global $CFG;
        if (empty($CFG->sebfix_secret) || strlen($CFG->sebfix_secret) < 32) {
            throw new \moodle_exception('nosecret', 'local_sebfix');
        }
        return $CFG->sebfix_secret;
    }

    /**
     * Signature du token. On signe l'ensemble des liaisons, pas seulement
     * cmid|uid|t : ainsi un token ne peut pas être rejoué sur une autre IP,
     * un autre UA, ou avec une autre attestation. C'est ça le "binding".
     */
    public static function sign(array $claims): string {
        // Ordre figé et séparateur non ambigu pour éviter les collisions de concat.
        $msg = implode("\x1f", [
            $claims['cmid'], $claims['uid'], $claims['iat'], $claims['exp'],
            $claims['ip'] ?? '', $claims['ja3'] ?? '', $claims['ua'] ?? '',
            $claims['fp'] ?? '', $claims['attest'] ?? '', $claims['nonce'],
        ]);
        return hash_hmac('sha256', $msg, self::server_secret());
    }

    /** Comparaison constant-time. */
    public static function equals(string $a, string $b): bool {
        return hash_equals($a, $b);
    }

    /** IP source réelle, en tenant compte du reverse proxy de confiance. */
    public static function client_ip(): string {
        // getremoteaddr() de Moodle respecte $CFG->reverseproxy et la liste
        // des proxies de confiance ; ne jamais faire confiance à X-Forwarded-For brut.
        return getremoteaddr('0.0.0.0');
    }

    /** JA3 TLS : DOIT être injecté par le terminateur TLS (nginx/HAProxy +
     *  module JA3). Moodle/PHP ne voit pas la poignée de main TLS. Vide sinon. */
    public static function client_ja3(): string {
        $h = $_SERVER['HTTP_X_TLS_JA3'] ?? '';
        return is_string($h) ? substr(preg_replace('/[^a-f0-9]/i', '', $h), 0, 64) : '';
    }

    /** User-Agent SEB exact (ex: "SEB 3.10.1.864 ... (WIN)"). */
    public static function client_ua(): string {
        return substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 255);
    }

    /** Hash d'un fingerprint navigateur soumis au lancement (canvas/webgl/tz/res). */
    public static function fingerprint_hash(string $raw): string {
        return hash('sha256', $raw);
    }

    /** Browser Exam Key envoyé par SEB. Présent mais NON suffisant : un client
     *  patché renvoie un BEK correct (cf. rapport §6.3). On le logue, on ne s'y fie pas. */
    public static function request_bek(): string {
        return $_SERVER['HTTP_X_SAFEEXAMBROWSER_REQUESTHASH'] ?? '';
    }

    public static function config_key(): string {
        return $_SERVER['HTTP_X_SAFEEXAMBROWSER_CONFIGKEYHASH'] ?? '';
    }
}
