<?php

/*
 * Runs the plugin's model, migration and settings API on OPNsense's own code, without a
 * firewall. Required first by the tests in this directory. OPNSENSE_CORE names a checkout
 * of github.com/opnsense/core at the release to test against:
 *     OPNSENSE_CORE=/path/to/core php net/os-carp-vip-dhcp/tests/php/core/test_settings.php
 * Only two things are stand-ins: the access check of the API (there is no logged-in user)
 * and Phalcon's validator, a PHP extension that none of the plugin's fields use.
 */

namespace Phalcon\Filter\Validation {
    interface ValidatorInterface
    {
    }
}

namespace Phalcon\Filter {
    class Validation
    {
        public function add($field, $validator)
        {
            throw new \LogicException("$field needs Phalcon's " . get_class($validator));
        }

        public function validate($data)
        {
            return [];
        }
    }
}

namespace {
    require __DIR__ . '/../strict.php';

    use OPNsense\Autoload\Loader;
    use OPNsense\CarpVipDhcp\Api\SettingsController;
    use OPNsense\CarpVipDhcp\CarpVipDhcp;
    use OPNsense\Core\AppConfig;
    use OPNsense\Core\Config;
    use OPNsense\Mvc\Request;

    const KEEPER_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const KEEPER_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

    $core = getenv('OPNSENSE_CORE') . '/src/opnsense/mvc/app';
    if (!is_file("$core/config/AppConfig.php")) {
        fwrite(STDERR, "OPNSENSE_CORE must name a checkout of opnsense/core\n");
        exit(2);
    }

    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    $scratch = sys_get_temp_dir() . '/carpvipdhcp-core-' . getmypid();
    mkdir("$scratch/backup", 0700, true);
    register_shutdown_function(function () use ($scratch) {
        foreach (array_merge(glob("$scratch/backup/*"), glob("$scratch/*.*")) as $file) {
            unlink($file);
        }
        rmdir("$scratch/backup");
        rmdir($scratch);
    });

    require_once "$core/config/AppConfig.php";
    new AppConfig([
        'application' => [
            'configDir' => $scratch,
            'configDefault' => "$scratch/none.xml",
            'cacheDir' => $scratch,
            'tempDir' => $scratch,
        ],
        'globals' => ['debug' => false, 'owner' => get_current_user(), 'simulate_mode' => false],
    ]);
    require_once "$core/library/OPNsense/Autoload/Loader.php";
    $plugin = __DIR__ . '/../../../src/opnsense/mvc/app';
    (new Loader([
        "$plugin/controllers", "$plugin/models", "$plugin/library",
        "$core/controllers", "$core/models", "$core/library",
    ]))->register();

    class SettingsWithoutLogin extends SettingsController
    {
        public function __construct()
        {
            $this->request = new Request();
        }

        protected function throwReadOnly()
        {
        }
    }

    /** One keeper as config.xml stores it. */
    function keeper_xml($uuid, $fields)
    {
        $xml = '';
        foreach ($fields as $name => $value) {
            $xml .= "<$name>" . htmlspecialchars($value, ENT_XML1) . "</$name>";
        }
        return "<keeper uuid=\"$uuid\">$xml</keeper>";
    }

    /** Make config.xml hold these keepers, stored by that version of the model. */
    function stored($version, ...$keepers)
    {
        global $scratch;
        $vips = '';
        foreach (['192.0.2.10', '192.0.2.11', '192.0.2.12', '2001:db8::10'] as $i => $address) {
            $vhid = $i + 1;
            $vips .= "<vip uuid=\"{$vhid}1111111-1111-4111-8111-111111111111\"><interface>wan</interface>"
                . "<mode>carp</mode><subnet>$address</subnet><subnet_bits>24</subnet_bits><vhid>$vhid</vhid></vip>";
        }
        file_put_contents("$scratch/config.xml", '<?xml version="1.0"?><opnsense>'
            . '<interfaces><wan><if>vtnet0</if><ipaddr>192.0.2.2</ipaddr><enable>1</enable></wan></interfaces>'
            . "<virtualip>$vips</virtualip><OPNsense><CarpVipDhcp version=\"$version\"><keepers>"
            . implode('', $keepers) . '</keepers></CarpVipDhcp></OPNsense></opnsense>');
        Config::getInstance()->forceReload();
    }

    /** A field of that keeper as config.xml holds it now; null when it is not there. */
    function saved($uuid, $field)
    {
        Config::getInstance()->forceReload();
        foreach (Config::getInstance()->object()->OPNsense->CarpVipDhcp->keepers->keeper as $keeper) {
            if ((string)$keeper->attributes()->uuid === $uuid) {
                return isset($keeper->$field) ? (string)$keeper->$field : null;
            }
        }
        return null;
    }

    /** What core's run_migrations.php does for the model: true when it migrated and saved. */
    function migrate()
    {
        $migrated = (new CarpVipDhcp(true))->runMigrations();
        if ($migrated) {
            Config::getInstance()->save();
        }
        return $migrated;
    }

    /** POST the fields of one keeper to the settings API, as the dialog does. */
    function post($action, $uuid, $fields = null)
    {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = $_REQUEST = $fields === null ? [] : ['keeper' => $fields];
        $arguments = $uuid === null ? [] : [$uuid];
        return (new SettingsWithoutLogin())->{"{$action}Action"}(...$arguments);
    }

    /** Compare, print and count; the exit code says whether all were equal. */
    function same($got, $want, $what)
    {
        global $checks, $failures;
        $checks++;
        if ($got !== $want) {
            $failures++;
            echo "FAIL: $what: got " . json_encode($got) . ', want ' . json_encode($want) . "\n";
        }
    }

    function finish()
    {
        global $checks, $failures;
        echo "$checks checks, " . (int)$failures . " failures\n";
        exit($failures ? 1 : 0);
    }
}
