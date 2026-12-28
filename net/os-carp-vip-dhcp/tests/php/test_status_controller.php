<?php

/**
 * The plugin version on the Status page, read from the file that the package brings.
 * Run: php tests/php/test_status_controller.php
 */

declare(strict_types=1);

namespace OPNsense\Base {
    class IndexController
    {
        public object $view;

        public function __construct()
        {
            $this->view = new class {
                public string $pluginVersion = '';

                public function pick(string $template): void
                {
                }
            };
        }
    }
}

namespace {
    require __DIR__ . '/strict.php';

    $dir = sys_get_temp_dir() . '/carpvipdhcp-version-' . getmypid();
    mkdir($dir);
    register_shutdown_function(static function () use ($dir): void {
        array_map('unlink', glob("$dir/*"));
        rmdir($dir);
    });

    if (!function_exists('gettext')) {
        function gettext(string $text): string
        {
            return $text;
        }
    }

    $controller = __DIR__ . '/../../src/opnsense/mvc/app/controllers/OPNsense/CarpVipDhcp/StatusController.php';
    $copy = "$dir/StatusController.php";
    file_put_contents($copy, str_replace("'/usr/local/opnsense/version/", "'$dir/", file_get_contents($controller)));
    require $copy;

    $shown = static function (?string $file) use ($dir): string {
        @unlink("$dir/carp-vip-dhcp");
        if ($file !== null) {
            file_put_contents("$dir/carp-vip-dhcp", $file);
        }
        $page = new \OPNsense\CarpVipDhcp\StatusController();
        $page->indexAction();
        return $page->view->pluginVersion;
    };
    foreach (
        [
            ['{"product_name": "x", "product_version": "1.21.0_1"}', '1.21.0_1'],
            [null, 'unknown'],
            ['', 'unknown'],
            ['not json', 'unknown'],
            ['"1.21.0"', 'unknown'],
            ['{"product_version": ""}', 'unknown'],
        ] as [$file, $want]
    ) {
        same($shown($file), $want, 'the version shown for ' . var_export($file, true));
    }
    finish();
}
