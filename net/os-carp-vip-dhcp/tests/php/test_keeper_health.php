<?php

/*
 * Tests for OPNsense\CarpVipDhcp\KeeperHealth: what the system status banner judges from
 * the configuration. Plain php, no framework:
 *     php net/os-carp-vip-dhcp/tests/php/test_keeper_health.php
 */

require __DIR__ . '/strict.php';
require __DIR__ . '/../../src/opnsense/mvc/app/models/OPNsense/CarpVipDhcp/KeeperHealth.php';

use OPNsense\CarpVipDhcp\KeeperHealth;

// The model allows a nudge interval of up to 3600 s. With a fixed 600 s limit a keeper
// that nudges less often was reported between two answered nudges.
foreach ([0 => 600, 30 => 600, 120 => 600, 200 => 600, 201 => 603, 900 => 2700, 3600 => 10800] as $interval => $want) {
    $got = KeeperHealth::arpReplyStaleSecs($interval);
    check($got === $want, "nudge interval {$interval}: stale after {$got}, not {$want}");
}

function keeper($vip, $enabled = true)
{
    return ['enabled' => $enabled, 'carpVip' => $vip];
}

$vips = [
    ['mode' => 'carp', 'subnet' => '192.0.2.10'],
    ['mode' => 'ipalias', 'subnet' => '192.0.2.20'],
];
$without = function (...$keepers) use ($vips) {
    return KeeperHealth::keepersWithoutCarpVip($keepers, $vips);
};
check($without(keeper('192.0.2.10')) === [], 'a keeper whose CARP VIP exists is fine');
check($without(keeper('192.0.2.30')) === ['192.0.2.30'], 'a keeper whose VIP is gone is named');
check($without(keeper('192.0.2.20')) === ['192.0.2.20'], 'an IP alias is no CARP VIP');
check($without(keeper('192.0.2.30', false)) === [], 'a disabled keeper is not judged');
check($without(keeper('')) === [], 'a keeper without an address has nothing to look up');
check(
    $without(keeper('192.0.2.40'), keeper('192.0.2.10'), keeper('192.0.2.30')) === ['192.0.2.40', '192.0.2.30'],
    'every one that is gone, in order'
);
check(KeeperHealth::keepersWithoutCarpVip([keeper('192.0.2.10')], []) === ['192.0.2.10'], 'no VIPs at all');

// What is saved but not applied: keeper.conf is what the keepers run on.
$vips = [
    ['mode' => 'carp', 'subnet' => '192.0.2.10', 'vhid' => '7'],
    ['mode' => 'carp', 'subnet' => '192.0.2.20', 'vhid' => '8'],
    ['mode' => 'ipalias', 'subnet' => '192.0.2.10', 'vhid' => '9'],
];
$record = fn($request, $vhid) => ['request' => $request, 'vhid' => $vhid];
$unapplied = fn($keepers, $records) => KeeperHealth::unapplied($keepers, $vips, $records);
$both = [keeper('192.0.2.10'), keeper('192.0.2.20')];
check($unapplied($both, [$record('192.0.2.10', '7'), $record('192.0.2.20', '8')]) === [], 'all is applied');
check(
    $unapplied($both, [$record('192.0.2.10', '6')]) === ['192.0.2.10' => 'vhid', '192.0.2.20' => 'missing'],
    'one with another VHID, one that does not run'
);
check($unapplied([keeper('192.0.2.10', false)], []) === [], 'a disabled keeper need not run');
check($unapplied([keeper('192.0.2.30')], []) === [], 'one without its VIP is said elsewhere');

finish();
