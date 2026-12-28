<?php

/*
 * Copyright (C) 2026 Tore Amundsen
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
 * FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY OR
 * CONSEQUENTIAL DAMAGES ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\CarpVipDhcp;

/**
 * What a follow changes in the configuration: the CARP VIP and the keepers that name its
 * address (follow_update.php). Plain functions on the configuration array, no framework, so
 * tests/php/test_followed_address.php runs them. WanGateway moves the gateway.
 */
final class FollowedAddress
{
    /**
     * Give the CARP VIP on the old address the new one and, when given, the new prefix
     * length. A change is marked only when there is one: a gateway-only update must not
     * re-add the CARP address (a prefix change does, and costs a CARP failover).
     *
     * @param array<string, mixed> $config
     * @return array{bool, bool} whether the VIP was changed, and whether its prefix length was
     */
    public static function moveVip(array &$config, string $oldIp, string $newIp, ?int $newBits): array
    {
        $changed = false;
        $bitsChanged = false;
        foreach (self::carpVips($config, $oldIp) as $i => $vip) {
            if ($oldIp !== $newIp) {
                $config['virtualip']['vip'][$i]['subnet'] = $newIp;
                $changed = true;
            }
            if ($newBits !== null && (string)($vip['subnet_bits'] ?? '') !== (string)$newBits) {
                $config['virtualip']['vip'][$i]['subnet_bits'] = $newBits;
                $changed = true;
                $bitsChanged = true;
            }
        }
        return [$changed, $bitsChanged];
    }

    /**
     * Whether the old address is a keeper's: only that follows the ISP. An earlier run or HA
     * sync may have moved the keeper already, with its VIP or alone. With both on the new
     * address, a VIP that still has the old one is not the keeper's.
     *
     * @param array<string, mixed> $config
     */
    public static function isKeepers(array $config, string $oldIp, string $newIp): bool
    {
        if (self::hasKeeper($config, $oldIp)) {
            return true;
        }
        $anothers = self::carpVips($config, $oldIp) !== [] && self::carpVips($config, $newIp) !== [];
        return self::hasKeeper($config, $newIp) && !$anothers;
    }

    /**
     * Whether a keeper has the address, enabled or not.
     *
     * @param array<string, mixed> $config
     */
    private static function hasKeeper(array $config, string $ip): bool
    {
        return in_array($ip, array_column(self::keepers($config), 'carpVip'), true);
    }

    /**
     * The firewall aliases that the enabled keepers keep on this address.
     *
     * @param array<string, mixed> $config
     * @return list<string>
     */
    public static function aliasNames(array $config, string $ip): array
    {
        $names = [];
        foreach (self::keepers($config) as $keeper) {
            if (($keeper['carpVip'] ?? '') === $ip && ($keeper['enabled'] ?? '') === '1') {
                $names[] = trim((string)($keeper['aliasName'] ?? ''));
            }
        }
        return array_values(array_unique(array_filter($names)));
    }

    /**
     * @param array<string, mixed> $config
     * @return array<int|string, array<string, mixed>>
     */
    private static function keepers(array $config): array
    {
        $keepers = (array)($config['OPNsense']['CarpVipDhcp']['keepers']['keeper'] ?? []);
        // a single keeper that is not in a list, as for the VIPs
        return isset($keepers['carpVip']) ? [$keepers] : $keepers;
    }

    /**
     * Give every keeper on the old address the new one, enabled or not.
     *
     * @param array<string, mixed> $config
     * @return bool whether a keeper was changed
     */
    public static function moveKeepers(array &$config, string $oldIp, string $newIp): bool
    {
        if ($oldIp === $newIp) {
            return false;
        }
        $keepers = self::keepers($config);
        $changed = false;
        foreach ($keepers as $i => $keeper) {
            if (($keeper['carpVip'] ?? '') === $oldIp) {
                $keepers[$i]['carpVip'] = $newIp;
                $changed = true;
            }
        }
        if ($changed) {
            $config['OPNsense']['CarpVipDhcp']['keepers']['keeper'] = $keepers;
        }
        return $changed;
    }

    /**
     * The interface key of the CARP VIP on this address ('' when the VIP names none), or
     * null when there is no such VIP.
     *
     * @param array<string, mixed> $config
     */
    public static function vipInterface(array $config, string $ip): ?string
    {
        foreach (self::carpVips($config, $ip) as $vip) {
            return (string)($vip['interface'] ?? '');
        }
        return null;
    }

    /**
     * Whether a keeper.conf has a record with every wanted field and none of the stale
     * ones. A record is pipe-separated key=value fields in no fixed order; a field matches
     * whole, so 192.0.2.1 is not found in 192.0.2.10.
     *
     * @param list<string> $wanted 'key=value' strings
     * @param list<string> $stale  'key=value' strings
     */
    public static function isRendered(string $keeperConf, array $wanted, array $stale): bool
    {
        foreach (explode("\n", $keeperConf) as $line) {
            $fields = explode('|', $line);
            if (!array_diff($wanted, $fields) && !array_intersect($stale, $fields)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The CARP VIPs on this address, with their index in the list (config.inc
     * makes a single VIP a list too).
     *
     * @param array<string, mixed> $config
     * @return array<int|string, array<string, mixed>>
     */
    private static function carpVips(array $config, string $ip): array
    {
        $vips = $config['virtualip']['vip'] ?? [];
        return array_filter(
            is_array($vips) ? $vips : [],
            fn($vip) => ($vip['mode'] ?? '') === 'carp' && ($vip['subnet'] ?? '') === $ip
        );
    }
}
