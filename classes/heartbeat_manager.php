<?php
namespace local_sebfix;

defined('MOODLE_INTERNAL') || die();

/**
 * R-3 — Heartbeat live + invalidation continue.
 *
 * La page d'examen (dans SEB) bat toutes les ~INTERVAL secondes. À chaque
 * battement on ré-évalue la validité de session (cf. session::validate) :
 * ré-attestation périmée/tampered, trou de heartbeat => on RÉVOQUE le token et
 * on renvoie kill=1 pour que la page se verrouille. C'est ce qui ferme le trou
 * "config déjà obtenue => SEB cracké continue de tourner".
 */
class heartbeat_manager {

    /** Intervalle nominal entre battements (s). */
    const INTERVAL = 5;

    /** Trou max toléré par défaut avant invalidation (s). */
    const MAXGAP_DEFAULT = 10;

    public static function maxgap(): int {
        $g = (int) get_config('local_sebfix', 'heartbeat_maxgap');
        return $g > 0 ? $g : self::MAXGAP_DEFAULT;
    }

    /** Initialise le suivi à l'ouverture de session. */
    public static function arm(int $tokenid): void {
        global $DB;
        if ($DB->record_exists('local_sebfix_heartbeat', ['tokenid' => $tokenid])) {
            return;
        }
        $DB->insert_record('local_sebfix_heartbeat', (object) [
            'tokenid'  => $tokenid,
            'lastbeat' => time(),
            'beats'    => 0,
            'maxgap'   => 0,
            'anomaly'  => 0,
        ]);
    }

    /**
     * Enregistre un battement PUIS ré-valide la session. Si invalide => révoque.
     * @return array{valid:bool, reason:string, kill:int, gap:int, next:int}
     */
    public static function beat(int $tokenid): array {
        global $DB;

        $token = $DB->get_record('local_sebfix_token', ['id' => $tokenid]);
        if (!$token) {
            throw new \moodle_exception('hb_unknown', 'local_sebfix');
        }

        $hb = $DB->get_record('local_sebfix_heartbeat', ['tokenid' => $tokenid]);
        if (!$hb) {
            self::arm($tokenid);
            $hb = $DB->get_record('local_sebfix_heartbeat', ['tokenid' => $tokenid]);
        }

        $now = time();
        $gap = $now - (int) $hb->lastbeat;
        $hb->beats    = (int) $hb->beats + 1;
        $hb->maxgap   = max((int) $hb->maxgap, $gap);
        $hb->lastbeat = $now;
        if ($gap > self::maxgap()) {
            $hb->anomaly = 1;
        }
        $DB->update_record('local_sebfix_heartbeat', $hb);

        // Ré-validation continue (attestation fraîche+clean, pas de trou).
        $token = $DB->get_record('local_sebfix_token', ['id' => $tokenid]);
        $v = session::validate($token);
        if (!$v['valid'] && $token->status !== 'revoked') {
            session::revoke($tokenid, $v['reason']);
        }

        return [
            'valid'  => (bool) $v['valid'],
            'reason' => $v['reason'],
            'kill'   => $v['valid'] ? 0 : 1,
            'gap'    => $gap,
            'next'   => self::INTERVAL,
        ];
    }

    /**
     * Balayage périodique (tâche planifiée) : révoque toute session dont le
     * dernier battement dépasse le seuil (poste qui a coupé le heartbeat).
     */
    public static function sweep(): int {
        global $DB;
        $now = time();
        $stale = $DB->get_records_select(
            'local_sebfix_heartbeat',
            'anomaly = 0 AND lastbeat < :cut',
            ['cut' => $now - self::maxgap()]
        );
        foreach ($stale as $hb) {
            $hb->anomaly = 1;
            $DB->update_record('local_sebfix_heartbeat', $hb);
            $tok = $DB->get_record('local_sebfix_token', ['id' => $hb->tokenid]);
            if ($tok && $tok->status === 'consumed') {
                session::revoke((int) $hb->tokenid, 'heartbeat_sweep');
            }
        }
        return count($stale);
    }
}
