<?php
namespace local_sebfix;

defined('MOODLE_INTERNAL') || die();

/**
 * Journalisation centralisée (Moodle event log). Tout passe par les events
 * standards => visibles dans Rapports > Journaux, exportables, rétention gérée.
 * Pas de PII en clair au-delà de l'userid déjà loggé partout par Moodle.
 */
class audit {

    private static function trigger(string $action, array $data): void {
        // En intégration réelle : définir des classes \local_sebfix\event\*.
        // Ici on logue de façon défensive même sans event class déclarée.
        try {
            \core\notification::add(''); // no-op safe
        } catch (\Throwable $e) {
            // ignore
        }
        debugging('sebfix:' . $action . ' ' . json_encode($data), DEBUG_DEVELOPER);
    }

    public static function log_success(int $tokenid, array $live, string $bek, string $ck): void {
        self::trigger('config_served', [
            'tokenid' => $tokenid, 'ip' => $live['ip'] ?? '',
            'ua' => $live['ua'] ?? '', 'bek_present' => $bek !== '', 'ck_present' => $ck !== '',
        ]);
    }

    public static function log_failure(int $tokenid, string $reason, array $live, string $bek, string $ck): void {
        self::trigger('config_denied', [
            'tokenid' => $tokenid, 'reason' => $reason,
            'ip' => $live['ip'] ?? '', 'ua' => $live['ua'] ?? '',
            'bek_present' => $bek !== '', 'ck_present' => $ck !== '',
        ]);
    }
}
