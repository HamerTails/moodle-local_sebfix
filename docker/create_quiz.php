<?php
// Crée un vrai cours + quiz et imprime le cmid. Force le chargement des
// classes de générateur (non autoloadées hors PHPUnit).
define('CLI_SCRIPT', true);
require('/opt/bitnami/moodle/config.php');
global $CFG;
require_once($CFG->libdir . '/testing/generator/data_generator.php');
require_once($CFG->libdir . '/testing/generator/component_generator_base.php');
require_once($CFG->libdir . '/testing/generator/module_generator.php');

$gen = new \testing_data_generator();
$course = $gen->create_course((object)['fullname' => 'SEB Exam Test', 'shortname' => 'sebexam2', 'category' => 1]);
$quizgen = $gen->get_plugin_generator('mod_quiz');
$quiz = $quizgen->create_instance(['course' => $course->id, 'name' => 'Examen verrouillé SEB']);
echo "QUIZ_CMID=" . (int)$quiz->cmid . "\n";
echo "COURSE_ID=" . (int)$course->id . "\n";
