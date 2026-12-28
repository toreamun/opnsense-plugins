<?php

/*
 * Tests for OPNsense\CarpVipDhcp\FollowedAddress: what a follow changes in the
 * configuration, and how it knows that keeper.conf has it. Plain php, no framework:
 *     php net/os-carp-vip-dhcp/tests/php/test_followed_address.php
 */

require __DIR__ . '/strict.php';
require __DIR__ . '/../../src/opnsense/mvc/app/models/OPNsense/CarpVipDhcp/FollowedAddress.php';

use OPNsense\CarpVipDhcp\FollowedAddress;

const OLD_IP = '192.0.2.10';
const NEW_IP = '198.51.100.10';

$failures = 0;
$checks = 0;

function same($got, $want, $what)
{
    global $failures, $checks;
    $checks++;
    if ($got !== $want) {
        $failures++;
        echo "FAIL: $what: got " . json_encode($got) . ', want ' . json_encode($want) . "\n";
    }
}

function vip($subnet, $extra = [])
{
    return array_merge(['mode' => 'carp', 'interface' => 'wan', 'subnet' => $subnet, 'subnet_bits' => '24'], $extra);
}

function moveVip($vips, $newIp = NEW_IP, $newBits = null)
{
    $config = ['virtualip' => ['vip' => $vips]];
    $result = FollowedAddress::moveVip($config, OLD_IP, $newIp, $newBits);
    return [$result, $config['virtualip']['vip']];
}

$other = vip('192.0.2.100');
$alias = vip(OLD_IP, ['mode' => 'ipalias']);
same(moveVip([$other, vip(OLD_IP), $alias]), [[true, false], [$other, vip(NEW_IP), $alias]], 'only the CARP VIP moves');
same(
    moveVip([vip(OLD_IP)], NEW_IP, 23),
    [[true, true], [vip(NEW_IP, ['subnet_bits' => 23])]],
    'the address and the prefix'
);
same(
    moveVip([vip(OLD_IP)], OLD_IP, 23),
    [[true, true], [vip(OLD_IP, ['subnet_bits' => 23])]],
    'only the prefix'
);
same(moveVip([vip(OLD_IP)], OLD_IP, 24), [[false, false], [vip(OLD_IP)]], 'the prefix it has is no change');
same(moveVip([vip(OLD_IP)], OLD_IP), [[false, false], [vip(OLD_IP)]], 'a gateway-only update leaves the VIP');
same(moveVip([$other]), [[false, false], [$other]], 'no VIP on the old address');
foreach ([[], ['virtualip' => ''], ['virtualip' => ['vip' => '']]] as $config) {
    $before = $config;
    same(FollowedAddress::moveVip($config, OLD_IP, NEW_IP, 23), [false, false], 'no VIPs at all');
    same($config, $before, 'and nothing is added');
    same(FollowedAddress::vipInterface($config, OLD_IP), null, 'nor is an interface found');
}

$named = fn($ip, $alias, $enabled = '1') => ['enabled' => $enabled, 'carpVip' => $ip, 'aliasName' => $alias];
foreach (
    [
        'each name once' => [[$named(OLD_IP, 'a'), $named(OLD_IP, ' c '), $named(OLD_IP, 'a'), $named(OLD_IP, '')], ['a', 'c']],
        'not of another address, nor of a keeper that is off' => [[$named(NEW_IP, 'b'), $named(OLD_IP, 'd', '0')], []],
        'a single keeper' => [$named(OLD_IP, 'a'), ['a']],
        'no keepers' => ['', []],
    ] as $message => [$keepers, $names]
) {
    $config = ['OPNsense' => ['CarpVipDhcp' => ['keepers' => ['keeper' => $keepers]]]];
    same(FollowedAddress::aliasNames($config, OLD_IP), $names, "the aliases of an address: $message");
}

function moveKeepers($keepers, $newIp = NEW_IP)
{
    $config = ['OPNsense' => ['CarpVipDhcp' => ['keepers' => ['keeper' => $keepers]]]];
    $changed = FollowedAddress::moveKeepers($config, OLD_IP, $newIp);
    return [$changed, $config['OPNsense']['CarpVipDhcp']['keepers']['keeper']];
}

$on = fn($ip) => ['@attributes' => ['uuid' => 'u'], 'enabled' => '1', 'carpVip' => $ip];
$off = fn($ip) => ['enabled' => '0', 'carpVip' => $ip];
same(
    moveKeepers([$on('192.0.2.100'), $on(OLD_IP), $off(OLD_IP)]),
    [true, [$on('192.0.2.100'), $on(NEW_IP), $off(NEW_IP)]],
    'every keeper on the address, a disabled one too'
);
same(moveKeepers($on(OLD_IP)), [true, [$on(NEW_IP)]], 'a single keeper that is not in a list');
same(moveKeepers($off(OLD_IP)), [true, [$off(NEW_IP)]], 'a single keeper without attributes');
same(moveKeepers([$on('192.0.2.100')]), [false, [$on('192.0.2.100')]], 'no keeper on the address');
same(moveKeepers([$on(OLD_IP)], OLD_IP), [false, [$on(OLD_IP)]], 'the same address is no change');
$config = ['OPNsense' => []];
same(FollowedAddress::moveKeepers($config, OLD_IP, NEW_IP), false, 'no keepers at all');
same($config, ['OPNsense' => []], 'and nothing is added');

$interface = fn($vips, $ip) => FollowedAddress::vipInterface(['virtualip' => ['vip' => $vips]], $ip);
same($interface([$other, vip(NEW_IP, ['interface' => 'opt1'])], NEW_IP), 'opt1', 'the interface of the VIP');
same($interface([vip(NEW_IP, ['mode' => 'ipalias'])], NEW_IP), null, 'an IP alias is not the VIP');
same($interface([['mode' => 'carp', 'subnet' => NEW_IP]], NEW_IP), '', 'a VIP that names no interface');

$conf = "# request=192.0.2.10\nrequest=192.0.2.100|vipbits=24|wangw=\nvipbits=23|request=198.51.100.10|wangw=192.0.2.1\n";
$rendered = fn($wanted, $stale = []) => FollowedAddress::isRendered($conf, $wanted, $stale);
same($rendered(['request=198.51.100.10']), true, 'the new address is there');
same($rendered(['request=198.51.100.10', 'vipbits=23']), true, 'with its prefix, in any order');
same($rendered(['request=198.51.100.10', 'vipbits=24']), false, 'the prefix of another keeper does not count');
same($rendered(['request=192.0.2.10']), false, 'a longer address, or a comment, is not the address');
same($rendered(['request=198.51.100.10'], ['wangw=192.0.2.1']), false, 'the old gateway: not rendered yet');
same($rendered(['request=192.0.2.100'], ['wangw=192.0.2.1']), true, 'the old gateway on another keeper');
same(FollowedAddress::isRendered('', ['request=192.0.2.10'], []), false, 'an empty file');

echo "$checks checks, $failures failures\n";
exit($failures > 0 ? 1 : 0);
