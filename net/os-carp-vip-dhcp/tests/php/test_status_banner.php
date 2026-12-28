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
        public static $broken = false;

        public static function getInstance(): self
        {
            return new self();
        }

        public function object()
        {
            if (self::$broken) {
                throw new \Exception('config.xml is locked');
            }
            return simplexml_load_string(self::$xml);
        }
    }
}

namespace {
    use OPNsense\Core\Config;
    use OPNsense\System\Status\CarpVipDhcpStatus;
    use OPNsense\System\SystemStatusCode;

    require __DIR__ . '/strict.php';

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

    /** When each problem that may pass was first seen, as the banner notes it. */
    function noted(): array
    {
        global $since;
        $noted = json_decode((string)@file_get_contents($since), true);
        return is_array($noted) ? $noted : [];
    }

    // Judge a heartbeat as if its problem had lasted past the grace period.
    function lasting(?string $heartbeat, int $age = 0): string
    {
        global $since, $hb;
        file_put_contents($since, json_encode([VIP => time() - 1000, 'rewrite' => time() - 1000]));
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
    check(abs((noted()[VIP] ?? 0) - time()) < 5, 'a new problem is noted with its time');
    file_put_contents($since, json_encode([VIP => time() - 290]));
    check(banner() === [SystemStatusCode::OK, ''], 'a problem of 290 s raises no banner yet');
    file_put_contents($since, json_encode([VIP => time() - 310]));
    check(banner()[0] === SystemStatusCode::WARNING, 'a problem of 310 s raises the banner');

    // Each keeper has its own time: one that has failed for long does not hurry another's.
    $other = '192.0.2.20';
    $conf = file_get_contents("$dir/keeper.conf");
    file_put_contents("$dir/keeper.conf", "request=$other|iface=vtnet1\n", FILE_APPEND);
    $message = banner()[1];
    check(str_contains($message, VIP), "the keeper that has failed for long is said: '$message'");
    check(!str_contains($message, $other), "the one that just failed is not: '$message'");
    check(abs((noted()[$other] ?? 0) - time()) < 5, 'its own time is noted');
    file_put_contents($hb, time() . " $healthy\n");
    banner();
    check(array_keys(noted()) === [$other], 'a keeper that is well again is forgotten, the other is not');
    file_put_contents("$dir/keeper.conf", $conf);
    file_put_contents($hb, time() . " bound=- master=1\n");

    // What an older version or a full disk left behind counts as no note.
    foreach ([(string)(time() - 1000), '', '{"192.0.2.10": "x"}', '{"192.0.2.10": 0}', '['] as $odd) {
        file_put_contents($since, $odd);
        check(banner()[1] === '', "a note that cannot be read starts over: '$odd'");
        check(abs((noted()[VIP] ?? 0) - time()) < 5, "and is replaced: '$odd'");
    }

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
    @unlink($since);
    check(str_contains(banner()[1], '192.0.2.99 (its CARP VIP does not exist'), 'and it is said at the first look');

    $vips = '<virtualip><vip><mode>carp</mode><subnet>192.0.2.10</subnet></vip></virtualip>';
    Config::$xml = '<opnsense><OPNsense><CarpVipDhcp><keepers><keeper><enabled>0</enabled>'
        . "<carpVip>192.0.2.99</carpVip></keeper></keepers></CarpVipDhcp></OPNsense>$vips</opnsense>";
    check(lasting($healthy) === '', 'a disabled keeper without its VIP is no fault');
    Config::$xml = '<opnsense/>';

    // What is a fault on the master only is silent on a backup.
    foreach (['nudge=' . time() . ' arpok=' . (time() - 700), 'vmac=unknown', 'vmac=refused:other-carp',
              'vmac=unavailable:ngctl'] as $state) {
        check(lasting('bound=' . VIP . " master=0 $state") === '', "a backup with $state raises no banner");
    }
    check(lasting('bound=' . VIP . ' master=1 arpok=' . (time() - 9000)) === '', 'no nudge: arpok is not judged');
    check(str_contains(lasting('bound=192.0.2.100 master=1'), 'not holding'), 'the whole address must match');
    check(lasting('bound=- nudge=0') === '', 'a node that has not said its role is no confirmed master');

    // The limit for a silent gateway follows the keeper's own nudge interval.
    file_put_contents("$dir/keeper.conf", 'request=' . VIP . "|iface=vtnet0|arpnudge=900\n");
    $silent = fn($age) => lasting('bound=' . VIP . ' master=1 nudge=' . time() . ' arpok=' . (time() - $age));
    check($silent(2600) === '', 'silent for 2600 s with a nudge every 900 s is no fault');
    check(str_contains($silent(2800), 'stopped answering ARP'), 'silent for 2800 s with a nudge every 900 s');

    // The first page load after a fault that is certain says so, however long nobody looked.
    $pid = "$dir/carpvipdhcp-192_0_2_10.pid";
    function firstLook(?string $heartbeat, int $age = 0, ?int $startedAgo = null): string
    {
        global $since, $hb, $pid;
        @unlink($since);
        @unlink($hb);
        @unlink($pid);
        if ($heartbeat !== null) {
            file_put_contents($hb, (time() - $age) . ' ' . $heartbeat . "\n");
        }
        if ($startedAgo !== null) {
            touch($pid, time() - $startedAgo);
        }
        clearstatcache();
        return banner()[1];
    }
    $certain = [
        'daemon stalled' => firstLook($healthy, 36000, 90000),
        'no heartbeat' => firstLook(null, 0, 700),
        'not holding the lease' => firstLook('bound=- master=1 demote_now=1'),
        'different address' => firstLook('MISMATCH got=192.0.2.77 want=' . VIP),
        'configuration error' => firstLook('bound=- master=0 cfgerr=1'),
        'VLAN priority' => firstLook('bound=' . VIP . ' master=1 pcperr=EINVAL'),
        'not active on the master (failed:build); ' => firstLook('bound=- master=1 demote_now=1 vmac=failed:build'),
        '(unknown); not holding the lease' => firstLook('bound=- master=1 demote_now=1 vmac=unknown'),
    ];
    foreach ($certain as $want => $message) {
        check(str_contains($message, $want), "the first look should say '$want', said '$message'");
    }

    // Several faults at once: the cause is said, not what follows from it, whatever their order.
    $faults = [
        'different address' => 'MISMATCH',
        'configuration error' => 'cfgerr=1',
        'VLAN priority' => 'pcperr=EINVAL',
        'not active on the master' => 'vmac=refused:other',
    ];
    while ($faults !== []) {
        $message = lasting('bound=- master=1 ' . implode(' ', array_reverse($faults)));
        $want = array_key_first($faults);
        check(str_contains($message, $want), "'$want' comes first, said '$message'");
        array_shift($faults);
        foreach (array_keys($faults) as $later) {
            check(!str_contains($message, $later), "'$later' is not said beside '$want'");
        }
    }

    // What a start passes through is not said at the first look.
    check(firstLook(null) === '', 'no heartbeat yet');
    check(firstLook($healthy, 36000, 5) === '', 'a heartbeat from before the start is not a stalled daemon');
    check(firstLook('bound=- master=0 cfgerr=1', 60, 5) === '', 'an error from before the start is not said');
    foreach (['unknown', 'unavailable:ngctl', 'refused:other', 'failed:teardown'] as $state) {
        check(firstLook('bound=' . VIP . " master=1 vmac=$state") === '', "a rewrite that may still settle: $state");
    }
    check(
        firstLook('bound=' . VIP . ' master=1 nudge=1 arpok=' . (time() - 9000)) === '',
        'a new master has the reply from its last time as master until the gateway answers'
    );
    check(firstLook('bound=' . VIP . ' master=1', 0, -7200) === '', 'started before the clock was set back');
    check(!file_exists($since), 'and that keeper is healthy');
    check(firstLook($healthy, -86400) === '', 'a heartbeat from before the clock was set back');
    check(firstLook($healthy, 36000, -7200) !== '', 'a clock set back does not hide a stalled daemon');
    @unlink($pid);

    // A master that is still acquiring is healthy, also with a note left from an older problem.
    check(lasting('bound=- master=1 demote_now=0') === '', 'an acquiring master raises no banner');
    check(!file_exists($since), 'an acquiring master clears an old note');

    // A follow that did not reach the configuration: the keeper holds an address the VIP does not have.
    check(
        str_contains(lasting('bound=192.0.2.100 master=1 demote_now=0'), 'not holding the lease'),
        'a lease on another address than the VIP is said when it lasts'
    );
    check(firstLook('bound=192.0.2.100 master=1 demote_now=0') === '', 'a follow under way is not said');

    // A clock that was set back: a heartbeat from the future is no proof of life.
    check(str_contains(lasting($healthy, -86400), 'daemon stalled'), 'a heartbeat from tomorrow');
    firstLook('bound=192.0.2.100 master=1');
    file_put_contents($since, json_encode([VIP => time() + 86400]));
    check(banner()[1] === '', 'a note from the future is no sign that it has lasted');
    check(noted()[VIP] <= time(), 'a note from the future starts over');

    // What keeper.conf may look like.
    $record = 'request=' . VIP . "|iface=vtnet0|arpnudge=120\n";
    file_put_contents("$dir/keeper.conf", "request=|iface=vtnet1\nodd|$record");
    check(str_contains(lasting(null), VIP . ' (no heartbeat)'), 'a field without a value is passed over');
    unlink("$dir/keeper.conf");
    check(lasting(null) === '', 'no keeper.conf: no keeper is meant to run');
    file_put_contents("$dir/keeper.conf", $record);

    // Saved but not applied: both nodes would be passive, and look like healthy backups.
    $configured = fn($vhid) => '<opnsense><OPNsense><CarpVipDhcp><keepers><keeper><enabled>1</enabled>'
        . '<carpVip>' . VIP . '</carpVip></keeper></keepers></CarpVipDhcp></OPNsense><virtualip><vip><mode>carp</mode>'
        . '<subnet>' . VIP . "</subnet><vhid>$vhid</vhid></vip></virtualip></opnsense>";
    file_put_contents("$dir/keeper.conf", 'request=' . VIP . "|iface=vtnet0|vhid=7|arpnudge=120\n");
    $before = Config::$xml;
    Config::$xml = $configured('7');
    check(lasting('bound=- master=0') === '', 'the same VHID is applied');
    $message = lasting('bound=- master=0 novip=1');
    check(str_contains($message, VIP . ' (its CARP VIP is not on the interface'), "a VIP that is gone: '$message'");
    check(firstLook('bound=- master=0 novip=1') === '', 'a VIP that has just gone may come back');
    Config::$xml = $configured('8');
    $message = lasting('bound=- master=0 novip=1');
    check(str_contains($message, VIP . ' (its VHID was changed; press Apply'), "another VHID: '$message'");
    check(!str_contains($message, 'not on the interface'), "the cause is said, not what follows: '$message'");
    check(firstLook('bound=- master=0') === '', 'between Save and Apply nothing is said');
    file_put_contents("$dir/keeper.conf", '');
    check(str_contains(lasting(null), VIP . ' (enabled, but not running on this node; press Apply'), 'no record');
    Config::$xml = $before;
    file_put_contents("$dir/keeper.conf", $record);

    // OPNsense collects every status in one script: nothing may be thrown out of ours.
    Config::$broken = true;
    try {
        [$status, $message] = banner();
        check($status === SystemStatusCode::WARNING, 'a check that fails is a warning');
        check(str_contains($message, 'config.xml is locked'), "a check that fails says why: '$message'");
    } catch (\Throwable $e) {
        check(false, 'collectStatus() threw: ' . $e->getMessage());
    }
    Config::$broken = false;

    finish();
}
