<?php

/*
 * Runs OPNsense\System\Status\CarpVipDhcpStatus::collectStatus() against run files in a
 * scratch directory: when the banner is raised, what it says, and when it clears. The
 * OPNsense classes it needs are stand-ins. Plain php, no framework:
 *     php net/os-carp-vip-dhcp/tests/php/test_status_banner.php
 */

namespace OPNsense\System {
    abstract class AbstractStatus
    {
        protected $internalPriority = 100;
        protected $internalPersistent = false;
        protected $internalIsBanner = false;
        protected $internalScope = [];
        protected $internalTitle = null;
        protected $internalLocation = null;
        protected $internalMessage = null;
        protected $internalStatus = SystemStatusCode::OK;

        public function isBanner(): bool
        {
            return $this->internalIsBanner;
        }

        public function result(): array
        {
            return [$this->internalStatus, (string)$this->internalMessage];
        }
    }

    enum SystemStatusCode
    {
        case OK;
        case WARNING;
    }
}

namespace OPNsense\Core {
    class Config
    {
        public static $xml = '<opnsense/>';

        public static function getInstance(): self
        {
            return new self();
        }

        public function object()
        {
            return simplexml_load_string(self::$xml);
        }
    }
}

namespace {
    use OPNsense\Core\Config;
    use OPNsense\System\Status\CarpVipDhcpStatus;
    use OPNsense\System\SystemStatusCode;

    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    require __DIR__ . '/strict.php';

    $failures = 0;

    function check($cond, $what)
    {
        global $failures;
        if (!$cond) {
            $failures++;
            echo "FAIL: $what\n";
        }
    }

    $dir = sys_get_temp_dir() . '/carpvipdhcp-banner-' . getmypid();
    mkdir($dir);
    register_shutdown_function(function () use ($dir) {
        array_map('unlink', glob("$dir/*"));
        rmdir($dir);
    });

    // The classes as shipped, but for the directories they read.
    $app = __DIR__ . '/../../src/opnsense/mvc/app';
    $sources = [
        "$app/models/OPNsense/CarpVipDhcp/KeeperFiles.php",
        "$app/models/OPNsense/CarpVipDhcp/KeeperHealth.php",
        "$app/models/OPNsense/CarpVipDhcp/VmacEgressRules.php",
        "$app/library/OPNsense/System/Status/CarpVipDhcpStatus.php",
    ];
    foreach ($sources as $source) {
        $copy = "$dir/" . basename($source);
        $code = str_replace(["'/var/run", "'/usr/local/etc/carpvipdhcp"], "'$dir", file_get_contents($source));
        file_put_contents($copy, $code);
        require $copy;
    }

    const VIP = '192.0.2.10';
    $since = "$dir/carpvipdhcp-notice.state";
    $hb = "$dir/carpvipdhcp-192_0_2_10.hb";

    function banner(): array
    {
        $status = new CarpVipDhcpStatus();
        $status->collectStatus();
        return $status->result();
    }

    // Judge a heartbeat as if its problem had lasted past the grace period.
    function lasting(?string $heartbeat, int $age = 0): string
    {
        global $since, $hb;
        file_put_contents($since, (string)(time() - 1000));
        if ($heartbeat === null) {
            @unlink($hb);
        } else {
            file_put_contents($hb, (time() - $age) . ' ' . $heartbeat . "\n");
        }
        [$status, $message] = banner();
        check(($status === SystemStatusCode::WARNING) === ($message !== ''), "status and message differ: $message");
        return $message;
    }

    file_put_contents("$dir/keeper.conf", "# comment\n\nrequest=" . VIP . "|iface=vtnet0|arpnudge=120\niface=none\n");

    check((new CarpVipDhcpStatus())->isBanner(), 'the status is shown as a banner');

    $healthy = 'bound=' . VIP . ' master=1 nudge=' . time() . ' arpok=' . time() . ' gw=192.0.2.1';
    check(lasting($healthy) === '', 'a healthy master raises no banner');
    check(!file_exists($since), 'a healthy node forgets when the last problem began');
    check(lasting('bound=- master=0') === '', 'a backup without a lease is healthy');

    $cases = [
        'no heartbeat' => null,
        'not holding the lease' => 'bound=- master=1',
        'ISP handed a different address' => 'MISMATCH got=192.0.2.77 want=' . VIP,
        'configuration error' => 'bound=- master=0 cfgerr=1',
        'VLAN priority not applied (EINVAL)' => 'bound=' . VIP . ' master=1 pcperr=EINVAL',
        'gateway stopped answering ARP' => 'bound=' . VIP . ' master=1 nudge=' . time() . ' arpok=' . (time() - 700),
        'cannot be verified (unknown)' => 'bound=' . VIP . ' master=1 vmac=unknown',
        'cannot be verified (unavailable:ngctl)' => 'bound=' . VIP . ' master=1 vmac=unavailable:ngctl',
        'not active on the master (refused:other)' => 'bound=' . VIP . ' master=1 vmac=refused:other',
        'could not be removed' => 'bound=' . VIP . ' master=0 vmac=failed:teardown',
    ];
    foreach ($cases as $want => $heartbeat) {
        $message = lasting($heartbeat);
        check(str_contains($message, $want), "'$heartbeat' should say '$want', said '$message'");
        check(str_contains($message, VIP), "'$heartbeat' should name the keeper, said '$message'");
        // OPNsense shows a banner as plain text, without the status's own link.
        check(
            str_ends_with($message, 'See Interfaces: Virtual IPs DHCP: Status.'),
            "'$heartbeat' should say where to look, said '$message'"
        );
    }
    check(lasting($healthy, 590) === '', 'a heartbeat of 590 s is fresh');
    check(str_contains(lasting($healthy, 610), 'daemon stalled'), 'a heartbeat of 610 s is stale');
    check(lasting('bound=' . VIP . ' master=1 nudge=' . time() . ' arpok=0') === '', 'a gateway never seen is no fault');

    // The grace period: silent and noted at first, silent within it, raised after it.
    @unlink($since);
    file_put_contents($hb, time() . " bound=- master=1\n");
    check(banner() === [SystemStatusCode::OK, ''], 'a new problem raises no banner yet');
    check(abs((int)@file_get_contents($since) - time()) < 5, 'a new problem is noted with its time');
    file_put_contents($since, (string)(time() - 290));
    check(banner() === [SystemStatusCode::OK, ''], 'a problem of 290 s raises no banner yet');
    file_put_contents($since, (string)(time() - 310));
    check(banner()[0] === SystemStatusCode::WARNING, 'a problem of 310 s raises the banner');

    // A rewrite that could not be removed is said once, by its marker.
    file_put_contents("$dir/carpvipdhcp-vmac.left.vmac_vtnet0_10", '');
    $message = lasting('bound=' . VIP . ' master=0 vmac=failed:teardown');
    check(substr_count($message, 'could not be removed') === 1, "the leftover rewrite is said once: '$message'");
    check(str_contains($message, 'vmac_vtnet0_10'), "the leftover rewrite is named: '$message'");
    unlink("$dir/carpvipdhcp-vmac.left.vmac_vtnet0_10");

    Config::$xml = '<opnsense><OPNsense><CarpVipDhcp><keepers><keeper><enabled>1</enabled>'
        . '<carpVip>192.0.2.99</carpVip></keeper></keepers></CarpVipDhcp></OPNsense>'
        . '<virtualip><vip><mode>carp</mode><subnet>192.0.2.10</subnet></vip></virtualip></opnsense>';
    check(str_contains(lasting($healthy), '192.0.2.99 (its CARP VIP does not exist'), 'a keeper without its VIP');

    if ($failures > 0) {
        exit(1);
    }
    echo "ok\n";
}
