<?php
namespace local_sebfix;

defined('MOODLE_INTERNAL') || die();

/**
 * Fabrique la config .seb servie à SEB pour un examen donné.
 *
 * POINT D'INTÉGRATION (à câbler côté intégrateur) :
 *  - Charger le template .seb de l'examen (le config.seb existant, par cmid).
 *  - Y injecter dynamiquement :
 *      * un Browser Exam Key de SESSION (unique par token, pas un secret statique)
 *      * l'URL de heartbeat /local/sebfix/heartbeat.php?id=<tokenid>&tok=...
 *      * le startURL réel de l'examen
 *  - Encoder selon le mode SEB voulu :
 *      * plist XML clair (config.seb actuel),
 *      * ou plist gzip + PKCS7 chiffré (recommandé : config "unconfigured client"
 *        impossible à ouvrir hors SEB et illisible par l'étudiant).
 *
 * Rappel honnête : injecter un BEK de session ne ferme pas F-2 (un client patché
 * lit le BEK en mémoire et le renvoie correct). L'intérêt est la corrélation
 * serveur : BEK de session unique => on sait quel token a généré quelle requête.
 */
class config_builder {

    /** @return array{mimetype:string, body:string} */
    public static function build_for_cmid(int $cmid, int $tokenid): array {
        global $CFG, $DB;

        // 1. Récupérer le template .seb de l'examen.
        //    (Stockage suggéré : un fichier par cmid en file storage Moodle, ou
        //     un champ config dans une table d'examens. Ici : fallback template.)
        $template = self::load_template($cmid);

        // 2. BEK de session unique (lié au token).
        $sessionbek = hash('sha256', $tokenid . '|' . security::server_secret());

        // 3. URL de heartbeat à injecter.
        $hburl = $CFG->wwwroot . '/local/sebfix/heartbeat.php?id=' . $tokenid;

        // 4. Injection dans le plist. Implémentation réelle : parser le plist et
        //    setter les clés browserExamKey / startURL / sebServerURL proprement.
        $body = strtr($template, [
            '{{SESSION_BEK}}' => $sessionbek,
            '{{HEARTBEAT_URL}}' => htmlspecialchars($hburl, ENT_XML1),
        ]);

        return ['mimetype' => 'application/seb', 'body' => $body];
    }

    private static function load_template(int $cmid): string {
        global $CFG;
        // À remplacer par la vraie source. Fallback : template minimal de dev.
        $file = $CFG->dirroot . '/local/sebfix/templates/' . $cmid . '.seb';
        if (is_readable($file)) {
            return file_get_contents($file);
        }
        $default = $CFG->dirroot . '/local/sebfix/templates/default.seb';
        if (is_readable($default)) {
            return file_get_contents($default);
        }
        throw new \moodle_exception('notemplate', 'local_sebfix');
    }
}
