<?php
defined('MOODLE_INTERNAL') || die();

$capabilities = [
    // Voir le tableau de bord d'intégrité / anomalies (examinateurs).
    'local/sebfix:viewmonitor' => [
        'captype' => 'read',
        'contextlevel' => CONTEXT_MODULE,
        'archetypes' => [
            'editingteacher' => CAP_ALLOW,
            'manager' => CAP_ALLOW,
        ],
    ],
];
