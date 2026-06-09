<?php
namespace local_sebfix;

defined('MOODLE_INTERNAL') || die();

/**
 * Nonce de vérification déclenchée au clic (modèle A).
 *
 * launch.php (session étudiant authentifiée) émet un nonce lié à (user, cmid).
 * Le nonce part dans le lien sebverify:// vers le verificator local. Le
 * verificator le rejoue sur attest_nonce.php avec ses hashs → ça autorise UNE
 * attestation pour ce (user, cmid) SANS que le verificator ait à se loguer.
 * Court, usage unique, stocké hashé.
 */
class nonce {

    /** Fenêtre pour que le verificator s'exécute et réponde (s). */
    const TTL = 120;

    /** @return array{0:string,1:\stdClass} [nonce_brut, record] */
    public static function create(int $userid, int $cmid): array {
        global $DB;
        $raw = bin2hex(random_bytes(24));
        $now = time();
        $rec = (object) [
            'noncehash' => hash('sha256', $raw),
            'userid'    => $userid,
            'cmid'      => $cmid,
            'createdat' => $now,
            'expiresat' => $now + self::TTL,
            'status'    => 'pending',
            'attestid'  => null,
        ];
        $rec->id = $DB->insert_record('local_sebfix_nonce', $rec);
        return [$raw, $rec];
    }

    public static function resolve(string $raw): ?\stdClass {
        global $DB;
        $r = $DB->get_record('local_sebfix_nonce', ['noncehash' => hash('sha256', $raw)]);
        return $r ?: null;
    }

    /** Marque le résultat de la vérification (verdict + attestation liée). */
    public static function complete(int $id, string $verdict, ?int $attestid): void {
        global $DB;
        $DB->set_field('local_sebfix_nonce', 'status', $verdict, ['id' => $id]);
        if ($attestid) {
            $DB->set_field('local_sebfix_nonce', 'attestid', $attestid, ['id' => $id]);
        }
    }
}
