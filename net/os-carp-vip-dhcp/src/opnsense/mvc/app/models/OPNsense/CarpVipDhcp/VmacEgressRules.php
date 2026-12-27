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
 * The save-time requirements of "Send from the lease MAC while master" (vmacEgress,
 * experimental, #131). The keeper refuses most of the same things at run time, with
 * the reason on the Status page (leasekeeper/host/vmac.py); this catches them when a
 * keeper is saved. Plain data in and out, so it is tested without the framework
 * (tests/php/test_vmac_egress_rules.php); CarpVipDhcp::performValidation gathers the
 * data.
 *
 * Only what is being saved is judged: a keeper with the option on when it changed,
 * and another keeper on the same device when its VIP changed or it was switched on
 * (the message then sits on its own VIP field, where its dialog shows it). Switching a keeper off is not a
 * change to judge (it must always be possible); switching it on is. A keeper's own
 * refusal sits on the option's field when the save changed the option, else on the
 * field the save did change: the option's row is advanced-only, and a message on a
 * hidden row would not be seen. The other keepers count enabled
 * or not, like the model's other cross-keeper invariants. A requirement broken later
 * outside this model (a WAN switched to DHCP, a CARP VIP added on Interfaces: Virtual
 * IPs) does not block saving an unrelated keeper; the keeper's run-time checks cover
 * a DHCP WAN and another keeper on the interface.
 */
class VmacEgressRules
{
    /**
     * IPv4 address types where the node's own WAN address is leased. The node's
     * own traffic would also leave from the lease MAC while master, and an ISP that
     * binds the MAC drops it; the keeper also refuses at run time when a DHCP client
     * runs on the interface.
     */
    public const DYNAMIC_IPV4_TYPES = ['dhcp', 'pppoe', 'pptp', 'l2tp'];

    /**
     * The same for IPv6: an address from DHCPv6 or SLAAC is the node's own too, and
     * dhcp6c's own packets would also leave from the lease MAC. Not checked at run
     * time.
     */
    public const DYNAMIC_IPV6_TYPES = ['dhcp6', 'slaac'];

    /**
     * The device a CARP VIP's interface key maps to, or '' when it does not resolve. (The
     * template's physical_interface answers the key itself then, so that keeper is
     * rendered with an interface that does not exist and cannot send at all.)
     *
     * @param array<string, array<string, string>> $interfaces
     */
    private static function deviceOf(string $interfaceKey, array $interfaces): string
    {
        return isset($interfaces[$interfaceKey]['if']) ? (string)$interfaces[$interfaceKey]['if'] : '';
    }

    /**
     * The CARP VIP a keeper's carpVip names: [interface key, device, vhid], or null.
     * The last match wins, as in the keeper.conf template (its loop never breaks).
     *
     * @param array<array<string, string>> $vips
     * @param array<string, array<string, string>> $interfaces
     * @return array{string, string, string}|null
     */
    private static function carpVipByAddress(string $address, array $vips, array $interfaces): ?array
    {
        $found = null;
        foreach ($vips as $vip) {
            if (($vip['mode'] ?? '') === 'carp' && ($vip['subnet'] ?? '') === $address) {
                $key = (string)($vip['interface'] ?? '');
                $found = [$key, self::deviceOf($key, $interfaces), (string)($vip['vhid'] ?? '')];
            }
        }
        return $found;
    }

    /** The fields a keeper's own refusal may sit on, the first one the save changed. */
    private const MESSAGE_FIELDS = ['vmacEgress', 'carpVip', 'enabled', 'chaddrOverride'];

    /**
     * The fields of a keeper this save changes that are judged: all of 'changed',
     * less 'enabled' when the keeper is now disabled (switching it off is never
     * refused).
     *
     * @param array{enabled?: bool, changed?: list<string>} $keeper
     * @return list<string>
     */
    private static function judgedChangedFields(array $keeper): array
    {
        $fields = (array)($keeper['changed'] ?? []);
        if (empty($keeper['enabled'])) {
            $fields = array_diff($fields, ['enabled']);
        }
        return array_values(array_intersect(self::MESSAGE_FIELDS, $fields));
    }

    /**
     * @param array<array{
     *     ref: string, vmacEgress?: bool, enabled?: bool, carpVip?: string, chaddrOverride?: string,
     *     changed?: list<string>
     * }> $keepers ref: the model reference; changed: the names of the fields this save
     *     changes (of enabled, carpVip, chaddrOverride, vmacEgress)
     * @param array<array<string, string>> $vips the virtualip.vip entries: 'mode', 'subnet',
     *     'interface', 'vhid'
     * @param array<string, array<string, string>> $interfaces interface key => 'if' (the
     *     device), 'ipaddr' and 'ipaddrv6' (an address or its type)
     * @return list<array{string, string}> [field reference, message] for every requirement not met
     */
    public static function errors(array $keepers, array $vips, array $interfaces): array
    {
        $keeperVips = [];
        foreach ($keepers as $i => $keeper) {
            $keeperVips[$i] = self::carpVipByAddress((string)($keeper['carpVip'] ?? ''), $vips, $interfaces);
        }

        $errors = [];
        foreach ($keepers as $i => $keeper) {
            if (empty($keeper['vmacEgress'])) {
                continue;
            }
            $fields = self::judgedChangedFields($keeper);
            $changed = $fields !== [];
            $field = $keeper['ref'] . '.' . ($fields[0] ?? 'vmacEgress');
            if ($changed) {
                $errors[] = [$field, self::overrideProblem($keeper)];
            }

            $vip = $keeperVips[$i];
            if ($vip === null || $vip[1] === '') {
                continue;   // the VIP itself is checked elsewhere; this keeper cannot send
            }
            $sharing = array_filter(
                $keepers,
                fn($j) => $j !== $i && ($keeperVips[$j][1] ?? '') === $vip[1],
                ARRAY_FILTER_USE_KEY
            );
            foreach ($sharing as $other) {
                if ($changed) {
                    $errors[] = [$field, self::sharedDeviceProblem($vip[1])];
                }
                $errors[] = [$other['ref'] . '.carpVip', self::joiningProblem($other, $keeper, $vip[1])];
            }
            if ($changed) {
                // Another keeper's CARP group is reported above.
                $errors[] = [$field, $sharing === [] ? self::otherCarpGroupProblem($vip, $vips, $interfaces) : null];
                $errors[] = [$field, self::dynamicAddressProblem($vip, $interfaces)];
            }
        }
        return array_values(array_filter($errors, fn($error) => $error[1] !== null));
    }

    /**
     * A Client MAC override is refused: rewriting to the CARP virtual MAC would send the VIP's
     * traffic from a MAC the ISP never leased to; rewriting to the override would make CARP's
     * ARP replies carry the virtual MAC inside and the override outside (gear with dynamic ARP
     * inspection may drop them). If ever needed: rewrite to the override after a bench round
     * that checks both.
     *
     * @param array{chaddrOverride?: string} $keeper
     */
    private static function overrideProblem(array $keeper): ?string
    {
        return (string)($keeper['chaddrOverride'] ?? '') === '' ? null : gettext(
            'Sending from the lease MAC does not work with a Client MAC override. Clear the override.'
        );
    }

    /** What the keeper with the option is told about another keeper on its device. */
    private static function sharedDeviceProblem(string $device): string
    {
        return sprintf(gettext(
            'Another keeper\'s CARP VIP is on %s. It would send from this MAC too, '
            . 'and an interface has room for one rewrite.'
        ), $device);
    }

    /**
     * What the other keeper is told when this save puts it on the device of a keeper with the
     * option (its VIP changed, or it was switched on). Switching its own option off, or its
     * override, must stay possible, or two keepers that ended up sharing a device (a VIP moved
     * on Interfaces: Virtual IPs) could never be untangled.
     *
     * @param array{enabled?: bool, changed?: list<string>} $other
     * @param array{carpVip?: string} $keeper the one with the option
     */
    private static function joiningProblem(array $other, array $keeper, string $device): ?string
    {
        if (array_intersect(self::judgedChangedFields($other), ['carpVip', 'enabled']) === []) {
            return null;
        }
        return sprintf(gettext(
            'The keeper for %s sends from its lease MAC on %s (experimental option), so no other '
            . 'keeper may use a CARP VIP on that interface.'
        ), (string)($keeper['carpVip'] ?? ''), $device);
    }

    /**
     * A CARP VIP with another vhid on the keeper's device; the first one found.
     *
     * @param array{string, string, string} $vip the keeper's: interface key, device, vhid
     * @param array<array<string, string>> $vips
     * @param array<string, array<string, string>> $interfaces
     */
    private static function otherCarpGroupProblem(array $vip, array $vips, array $interfaces): ?string
    {
        list(, $device, $vhid) = $vip;
        foreach ($vips as $other) {
            if (
                ($other['mode'] ?? '') === 'carp'
                && self::deviceOf((string)($other['interface'] ?? ''), $interfaces) === $device
                && (string)($other['vhid'] ?? '') !== $vhid
            ) {
                return sprintf(gettext(
                    'Another CARP VIP (vhid %s) is on %s. It would send from this MAC too while '
                    . 'this node is master.'
                ), (string)($other['vhid'] ?? ''), $device);
            }
        }
        return null;
    }

    /**
     * An address of the node's own that is not static (DYNAMIC_IPV4_TYPES, DYNAMIC_IPV6_TYPES);
     * IPv4 is said first.
     *
     * @param array{string, string, string} $vip the keeper's: interface key, device, vhid
     * @param array<string, array<string, string>> $interfaces
     */
    private static function dynamicAddressProblem(array $vip, array $interfaces): ?string
    {
        list($key, $device) = $vip;
        $type = (string)($interfaces[$key]['ipaddr'] ?? '');
        $type6 = (string)($interfaces[$key]['ipaddrv6'] ?? '');
        if (in_array($type, self::DYNAMIC_IPV4_TYPES, true)) {
            return sprintf(gettext(
                'Sending from the lease MAC needs a static address on this node\'s WAN (%s uses %s). '
                . 'Its own traffic would leave from the lease MAC too.'
            ), $device, strtoupper($type));
        }
        if (in_array($type6, self::DYNAMIC_IPV6_TYPES, true)) {
            return sprintf(gettext(
                'Sending from the lease MAC needs a static IPv6 address, or none, on this node\'s WAN '
                . '(%s uses %s). Its own IPv6 traffic would leave from the lease MAC too.'
            ), $device, strtoupper($type6));
        }
        return null;
    }

    /** The marker file left for a removal that could not be confirmed (vmac.sh, vmac.py). */
    public const UNREMOVED_MARKER_PREFIX = 'carpvipdhcp-vmac.left.';

    /**
     * The nodes whose removal could not be confirmed, from the paths of the marker files
     * the shell side and the keeper leave (vmac.sh, vmac.py: one empty file per node,
     * created when a removal fails, removed when one is confirmed). Only well-formed
     * names of ours count (an interface name may hold '-'), so a stray file cannot
     * inject text into the system status message.
     *
     * @param array<string> $paths the marker file paths (a glob of UNREMOVED_MARKER_PREFIX in the run directory)
     * @return list<string> the node names, sorted, without duplicates
     */
    public static function unremovedNodes(array $paths): array
    {
        $nodes = [];
        foreach ($paths as $path) {
            $name = basename((string)$path);
            if (strncmp($name, self::UNREMOVED_MARKER_PREFIX, strlen(self::UNREMOVED_MARKER_PREFIX)) !== 0) {
                continue;
            }
            $node = substr($name, strlen(self::UNREMOVED_MARKER_PREFIX));
            if (preg_match('/^vmac_[A-Za-z0-9_-]{1,26}$/', $node)) {
                $nodes[$node] = true;
            }
        }
        $nodes = array_keys($nodes);
        sort($nodes);
        return $nodes;
    }
}
