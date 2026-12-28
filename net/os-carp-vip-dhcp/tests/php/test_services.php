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
    same(services(), [], 'a class of the plugin that cannot be loaded');

    require $root . 'opnsense/mvc/app/models/OPNsense/CarpVipDhcp/KeeperFiles.php';

    $services = services();
    same(count($services), 1, 'only the enabled keeper has a row');
    same($services[0]['id'], '192_0_2_10', 'id');
    same($services[0]['pidfile'], '/var/run/carpvipdhcp-192_0_2_10.pid', 'pidfile');
    same(
        $services[0]['configd']['restart'],
        ['carpvipdhcp restart_keeper 192_0_2_10'],
        'restart acts on that keeper only'
    );

    CarpVipDhcp::$failure = new \Exception('model');
    same(services(), [], 'a model that throws');
    CarpVipDhcp::$failure = new \Error('model class');
    same(services(), [], 'a model that cannot be loaded');

    finish();
}
