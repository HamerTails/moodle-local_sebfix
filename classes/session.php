<?php
namespace local_sebfix;

defined('MOODLE_INTERNAL') || die();

/**
 * Modèle de validité d'une session d'examen — le contrôle CONTINU.
 *
 * Le gate de lancement (launch/config_token) est ponctuel : une fois la config
 * récupérée, plus rien ne re-vérifie. C'est le trou observé en test (un SEB
 * cracké qui a obtenu sa config dans la fenêtre d'attestation continue de
 * tourner). Cette classe ferme ce trou : la session n'est valide QUE TANT QUE :
 *   - le token est consommé et non révoqué,
 *   - une attestation RÉCENTE de l'utilisateur est 'clean' (ré-attestation
 *     continue : si une ré-émission devient 'tampered', la session tombe),
 *   - le heartbeat n'a pas de trou (poste toujours vivant et surveillé).
 *
 * Le heartbeat (page d'examen) ré-évalue ça à chaque battement et révoque la
 * session si elle devient invalide ; un poll de statut permet à la page de se
 * verrouiller immédiatement.
 */
class session {

    /** @return array{valid:bool, reason:string} */
    public static function validate(\stdClass $token): array {
        global $DB;

        if ($token->status === 'revoked') {
            return ['valid' => false, 'reason' => 'revoked'];
        }
        if ($token->status !== 'consumed') {
            return ['valid' => false, 'reason' => 'not_open'];
        }

        // Ré-attestation continue.
        if (get_config('local_sebfix', 'require_attestation')) {
            $att = attestation_manager::latest_for_user((int) $token->userid);
            if (!$att) {
                return ['valid' => false, 'reason' => 'no_attestation'];
            }
            if ($att->verdict !== 'clean') {
                return ['valid' => false, 'reason' => 'attestation_tampered'];
            }
            if ((time() - (int) $att->createdat) > attestation_manager::ttl()) {
                return ['valid' => false, 'reason' => 'attestation_stale'];
            }
        }

        // Heartbeat vivant.
        $hb = $DB->get_record('local_sebfix_heartbeat', ['tokenid' => $token->id]);
        if ($hb && (time() - (int) $hb->lastbeat) > heartbeat_manager::maxgap()) {
            return ['valid' => false, 'reason' => 'heartbeat_gap'];
        }

        return ['valid' => true, 'reason' => 'ok'];
    }

    /** Révoque définitivement la session (token + flag anomalie). */
    public static function revoke(int $tokenid, string $reason): void {
        global $DB;
        $DB->set_field('local_sebfix_token', 'status', 'revoked', ['id' => $tokenid]);
        if ($DB->record_exists('local_sebfix_heartbeat', ['tokenid' => $tokenid])) {
            $DB->set_field('local_sebfix_heartbeat', 'anomaly', 1, ['tokenid' => $tokenid]);
        }
        audit::log_failure($tokenid, 'session_revoked_' . $reason, [], '', '');
    }

    /** Session live (token consommé le plus récent) d'un utilisateur pour un cmid. */
    public static function live_for(int $userid, int $cmid): ?\stdClass {
        global $DB;
        $rows = $DB->get_records_select(
            'local_sebfix_token',
            "userid = :u AND cmid = :c AND status = 'consumed'",
            ['u' => $userid, 'c' => $cmid],
            'id DESC', '*', 0, 1
        );
        return $rows ? reset($rows) : null;
    }
}
