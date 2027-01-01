<?php

/*
 * Stands in for OPNsense's config.inc when test_alias_sync.php runs manage_alias.php: the
 * configuration of the case on OPNsense's own models, with a configd that only notes what
 * it is asked.
 */

namespace OPNsense\Core {
    class Backend
    {
        public function configdRun($event, $detach = false, $timeout = 120, $connectTimeout = 10)
        {
            file_put_contents(getenv('ALIAS_RESULT') . '.reload', file_get_contents($GLOBALS['scratch'] . '/config.xml'));
            return getenv('ALIAS_RELOAD') . "\n";
        }
    }
}

namespace {
    // Before core.php registers its own, which removes the file.
    register_shutdown_function(function () {
        copy($GLOBALS['scratch'] . '/config.xml', getenv('ALIAS_RESULT'));
    });

    require getenv('ALIAS_TESTS') . '/core.php';

    file_put_contents("$scratch/config.xml", getenv('ALIAS_CONFIG'));
    OPNsense\Core\Config::getInstance()->forceReload();
    if (getenv('ALIAS_CONFIG_LATER')) {
        file_put_contents("$scratch/config.xml", getenv('ALIAS_CONFIG_LATER'));   // somebody else saves
    }
}
