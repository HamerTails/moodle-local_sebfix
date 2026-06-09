<?php
namespace local_sebfix\task;

defined('MOODLE_INTERNAL') || die();

use local_sebfix\heartbeat_manager;

/**
 * Tâche planifiée : flague les sessions d'examen devenues silencieuses (R-3).
 */
class sweep_heartbeats extends \core\task\scheduled_task {

    public function get_name(): string {
        return get_string('task_sweep', 'local_sebfix');
    }

    public function execute(): void {
        $flagged = heartbeat_manager::sweep();
        if ($flagged > 0) {
            mtrace("local_sebfix: $flagged session(s) flagged as anomalous (heartbeat gap).");
        }
    }
}
