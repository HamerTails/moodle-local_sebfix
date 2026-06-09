<?php
defined('MOODLE_INTERNAL') || die();

$tasks = [
    [
        'classname' => 'local_sebfix\task\sweep_heartbeats',
        'blocking'  => 0,
        'minute'    => '*',   // chaque minute : la fenêtre d'anomalie est de l'ordre de la seconde
        'hour'      => '*',
        'day'       => '*',
        'month'     => '*',
        'dayofweek' => '*',
    ],
];
