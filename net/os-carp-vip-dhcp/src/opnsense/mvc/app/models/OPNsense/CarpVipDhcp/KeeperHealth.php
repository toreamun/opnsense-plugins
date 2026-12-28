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
 * Judgements about a keeper that the system status banner shows, from the configuration
 * alone. Plain functions, no framework, so tests/php/test_keeper_health.php runs them.
 */
final class KeeperHealth
{
    /**
     * The gateway is silent when it has missed this many nudges (the Status page uses
     * the same number, status.py ARP_CONFIRM_NUDGE_INTERVALS), but never sooner than the
     * floor: the banner is an alert, so it waits longer than the page's own floor.
     */
    public const ARP_REPLY_STALE_NUDGE_INTERVALS = 3;
    public const ARP_REPLY_STALE_FLOOR_SECS = 600;

    /**
     * How long the gateway may go without answering ARP before the banner calls the
     * return path blackholed, for a keeper that nudges every $nudgeInterval seconds.
     */
    public static function arpReplyStaleSecs(int $nudgeInterval): int
    {
        return max(self::ARP_REPLY_STALE_FLOOR_SECS, self::ARP_REPLY_STALE_NUDGE_INTERVALS * $nudgeInterval);
    }

    /**
     * The addresses of the enabled keepers whose CARP VIP does not exist. The template
     * writes no keeper.conf record for such a keeper, and nothing else says why.
     *
     * @param array<array{enabled: bool, carpVip: string}> $keepers
     * @param array<array<string, string>> $vips the virtualip.vip entries: 'mode', 'subnet'
     * @return list<string> the addresses, in the keepers' order
     */
    public static function keepersWithoutCarpVip(array $keepers, array $vips): array
    {
        $carpVips = [];
        foreach ($vips as $vip) {
            if (($vip['mode'] ?? '') === 'carp') {
                $carpVips[] = $vip['subnet'] ?? '';
            }
        }

        $without = [];
        foreach ($keepers as $keeper) {
            if ($keeper['enabled'] && $keeper['carpVip'] !== '' && !in_array($keeper['carpVip'], $carpVips, true)) {
                $without[] = $keeper['carpVip'];
            }
        }
        return $without;
    }

    /**
     * The enabled keepers whose settings are saved but not applied: keeper.conf, which they run
     * on, has another VHID than the CARP VIP ('vhid') or no record at all ('missing'). One whose
     * VIP does not exist is keepersWithoutCarpVip's.
     *
     * @param array<array{enabled: bool, carpVip: string}> $keepers
     * @param array<array<string, string>> $vips the virtualip.vip entries: 'mode', 'subnet', 'vhid'
     * @param array<array<string, string>> $records the keeper.conf records
     * @return array<string, 'vhid'|'missing'> by address
     */
    public static function unapplied(array $keepers, array $vips, array $records): array
    {
        $vhids = [];
        foreach ($vips as $vip) {
            if (($vip['mode'] ?? '') === 'carp') {
                $vhids[$vip['subnet'] ?? ''] = $vip['vhid'] ?? '';   // the last one, as in the template
            }
        }
        $running = array_column($records, 'vhid', 'request');

        $unapplied = [];
        foreach ($keepers as $keeper) {
            $address = $keeper['carpVip'];
            if (!$keeper['enabled'] || !isset($vhids[$address])) {
                continue;
            }
            if (!isset($running[$address])) {
                $unapplied[$address] = 'missing';
            } elseif ($running[$address] !== $vhids[$address]) {
                $unapplied[$address] = 'vhid';
            }
        }
        return $unapplied;
    }
}
