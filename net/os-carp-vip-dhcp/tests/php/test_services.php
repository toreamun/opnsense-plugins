<?php

/**
 * Tests for carpvipdhcp_services(), the plugin's rows in OPNsense's list of services.
 * Core calls it without a try (plugins_services()), so nothing it throws may get out:
 * that would take the list down for every service. Plain PHP with a stand-in for the
 * model; run with: php tests/php/test_services.php
 */

namespace OPNsense\CarpVipDhcp {
    /** Stands in for the model: gives the rows of the test, or throws what the test says. */
    class CarpVipDhcp
    {
        public static array $rows = [];
        public static ?\Throwable $failure = null;
        public object $keepers;

        public function __construct()
        {
            if (self::$failure !== null) {
                throw self::$failure;
            }
            $this->keepers = new class (self::$rows) {
                public object $keeper;

                public function __construct(array $rows)
                {
                    $this->keeper = new class ($rows) {
                        public function __construct(private array $rows)
                        {
                        }

                        public function iterateItems(): array
                        {
                            return $this->rows;
                        }
                    };
                }
            };
        }
    }
}

namespace {
    require __DIR__ . '/strict.php';

    use OPNsense\CarpVipDhcp\CarpVipDhcp;

    if (!function_exists('gettext')) {
        function gettext(string $text): string
        {
            return $text;
        }
    }
    ini_set('error_log', '/dev/null');   // what the function logs is not this test's output

    $root = __DIR__ . '/../../src/';
    require $root . 'etc/inc/plugins.inc.d/carpvipdhcp.inc';

    $failed = 0;
    function check(string $name, mixed $got, mixed $want): void
    {
        global $failed;
        if ($got !== $want) {
            $failed++;
            echo "FAIL $name: got " . var_export($got, true) . ', want ' . var_export($want, true) . "\n";
        }
    }

    /** What the function answers, or the name of what it let out. */
    function services(): mixed
    {
        try {
            return carpvipdhcp_services();
        } catch (\Throwable $e) {
            return 'let out ' . get_class($e);
        }
    }

    CarpVipDhcp::$rows = [
        (object)['enabled' => '1', 'carpVip' => '192.0.2.10'],
        (object)['enabled' => '0', 'carpVip' => '192.0.2.11'],
    ];

    // First, while the class is not loaded: a file that is missing in the middle of an upgrade.
    check('a class of the plugin that cannot be loaded', services(), []);

    require $root . 'opnsense/mvc/app/models/OPNsense/CarpVipDhcp/KeeperFiles.php';

    $services = services();
    check('only the enabled keeper has a row', count($services), 1);
    check('id', $services[0]['id'], '192_0_2_10');
    check('pidfile', $services[0]['pidfile'], '/var/run/carpvipdhcp-192_0_2_10.pid');
    check(
        'restart acts on that keeper only',
        $services[0]['configd']['restart'],
        ['carpvipdhcp restart_keeper 192_0_2_10']
    );

    CarpVipDhcp::$failure = new \Exception('model');
    check('a model that throws', services(), []);
    CarpVipDhcp::$failure = new \Error('model class');
    check('a model that cannot be loaded', services(), []);

    echo $failed ? "$failed failed\n" : "ok\n";
    exit($failed ? 1 : 0);
}
