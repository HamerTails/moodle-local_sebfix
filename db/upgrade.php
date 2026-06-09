<?php
defined('MOODLE_INTERNAL') || die();

function xmldb_local_sebfix_upgrade($oldversion) {
    global $DB;
    $dbman = $DB->get_manager();

    // Table des nonces de vérification déclenchée au clic (modèle A).
    if ($oldversion < 2026060103) {
        $table = new xmldb_table('local_sebfix_nonce');
        if (!$dbman->table_exists($table)) {
            $table->add_field('id', XMLDB_TYPE_INTEGER, '10', null, XMLDB_NOTNULL, XMLDB_SEQUENCE, null);
            $table->add_field('noncehash', XMLDB_TYPE_CHAR, '64', null, XMLDB_NOTNULL, null, null);
            $table->add_field('userid', XMLDB_TYPE_INTEGER, '10', null, XMLDB_NOTNULL, null, null);
            $table->add_field('cmid', XMLDB_TYPE_INTEGER, '10', null, XMLDB_NOTNULL, null, null);
            $table->add_field('createdat', XMLDB_TYPE_INTEGER, '10', null, XMLDB_NOTNULL, null, null);
            $table->add_field('expiresat', XMLDB_TYPE_INTEGER, '10', null, XMLDB_NOTNULL, null, null);
            $table->add_field('status', XMLDB_TYPE_CHAR, '16', null, XMLDB_NOTNULL, null, 'pending');
            $table->add_field('attestid', XMLDB_TYPE_INTEGER, '10', null, null, null, null);
            $table->add_key('primary', XMLDB_KEY_PRIMARY, ['id']);
            $table->add_index('noncehash', XMLDB_INDEX_UNIQUE, ['noncehash']);
            $dbman->create_table($table);
        }
        upgrade_plugin_savepoint(true, 2026060103, 'local', 'sebfix');
    }

    return true;
}
