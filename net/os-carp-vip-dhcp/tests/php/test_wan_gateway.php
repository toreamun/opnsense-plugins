<?php

/*
 * Tests for OPNsense\CarpVipDhcp\WanGateway: the gateway entry a follow repoints. Plain
 * php, no framework:
 *     php net/os-carp-vip-dhcp/tests/php/test_wan_gateway.php
 */

require __DIR__ . '/strict.php';
require __DIR__ . '/../../src/opnsense/mvc/app/models/OPNsense/CarpVipDhcp/WanGateway.php';

use OPNsense\CarpVipDhcp\WanGateway;

const OLD_GW = '192.0.2.1';
const NEW_GW = '198.51.100.1';

$failures = 0;
$checks = 0;

function check($cond, $what)
{
    global $failures, $checks;
    $checks++;
    if (!$cond) {
        $failures++;
        echo "FAIL: $what\n";
    }
}

function gw($gateway, $extra = [])
{
    return array_merge(['interface' => 'wan', 'ipprotocol' => 'inet', 'gateway' => $gateway], $extra);
}

/* [changed, already moved, the Gateways model's list, the legacy list] after a repoint. */
function repoint($model, $legacy)
{
    $config = ['OPNsense' => [], 'gateways' => []];
    if ($model !== null) {
        $config['OPNsense']['Gateways'] = ['gateway_item' => $model];
    }
    if ($legacy !== null) {
        $config['gateways']['gateway_item'] = $legacy;
    }
    list($changed, $moved) = WanGateway::repoint($config, 'wan', OLD_GW, NEW_GW);
    return [
        $changed,
        $moved,
        $config['OPNsense']['Gateways']['gateway_item'] ?? null,
        $config['gateways']['gateway_item'] ?? null,
    ];
}

check(repoint([gw(OLD_GW)], null) === [true, false, [gw(NEW_GW)], null], 'the Gateways model');
check(repoint(null, [gw(OLD_GW)]) === [true, false, null, [gw(NEW_GW)]], 'a configuration with the legacy list only');
check(repoint('', [gw(OLD_GW)]) === [true, false, '', [gw(NEW_GW)]], 'an empty model means the legacy list');
check(repoint(gw(OLD_GW), null)[2] === [gw(NEW_GW)], 'a single entry, not in a list');

// The keeper.conf template reads the legacy list only when the model is empty; a leftover
// legacy copy is dead configuration, and a follow must not edit or count it.
check(
    repoint([gw(OLD_GW)], [gw(OLD_GW)]) === [true, false, [gw(NEW_GW)], [gw(OLD_GW)]],
    'both lists: only the one the template reads'
);
check(
    repoint([gw('192.0.2.9')], [gw(OLD_GW)]) === [false, false, [gw('192.0.2.9')], [gw(OLD_GW)]],
    'both lists: a match in the leftover copy is no match'
);

foreach (
    [
        'another interface' => ['interface' => 'opt1'],
        'IPv6' => ['ipprotocol' => 'inet6'],
        'a disabled gateway' => ['disabled' => '1'],
    ] as $what => $extra
) {
    check(repoint([gw(OLD_GW, $extra)], null) === [false, false, [gw(OLD_GW, $extra)], null], "{$what} is left alone");
}

$monitored = ['monitor' => OLD_GW];
$moved = ['monitor' => NEW_GW];
$other = ['monitor' => '203.0.113.1'];
check(repoint([gw(OLD_GW, $monitored)], null)[2] === [gw(NEW_GW, $moved)], 'a monitor on the old gateway moves too');
check(repoint([gw(OLD_GW, $other)], null)[2] === [gw(NEW_GW, $other)], 'another monitor address stays');
check(repoint([gw(NEW_GW)], null) === [false, true, [gw(NEW_GW)], null], 'an entry already moved is reported');
check(
    repoint([gw(NEW_GW, $monitored)], null) === [true, true, [gw(NEW_GW, $moved)], null],
    'already moved by hand, without its monitor'
);
check(
    repoint([gw('192.0.2.9', $monitored)], null) === [false, false, [gw('192.0.2.9', $monitored)], null],
    'the monitor of another gateway stays'
);

echo ($checks - $failures) . "/$checks checks passed\n";
exit($failures === 0 ? 0 : 1);
