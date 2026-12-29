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
 * How the keeper fields of model 1.3.0 map onto those of 1.4.0, for the
 * model when it loads keepers still in the old form. Plain PHP with no OPNsense dependency, so a
 * php script tests it in CI. Every mapping keeps what goes on the wire: the
 * same bytes in option 60 and 61 (only their place among the options can move),
 * and the same follow behaviour.
 */
class LegacyKeeperFields
{
    /** The client-id value the daemon reads as hardware type 1 + chaddr (any case). */
    private const LEGACY_CLIENT_ID_MAC = 'mac';

    /**
     * The IPv4 lease policy in force: the stored one, or for a keeper that has none the
     * former followIp checkbox ('1' = on). "failover" (enforce, and fail over on loss) was a
     * policy until 1.22.0; a keeper that has it enforces.
     */
    public static function leasePolicy(string $stored, string $followIp): string
    {
        if ($stored === '') {
            return $followIp === '1' ? 'follow' : 'enforce';
        }
        return $stored === 'failover' ? 'enforce' : $stored;
    }

    /**
     * The Client identifier choice and the Send Options for the former vendor
     * class and client-id fields, added to any Send Options already set.
     * Returns ['clientIdentifier' => default|none|options, 'sendOptions' => text,
     * 'sendOptionsEncoded' => the keeper.conf form]. A value set by hand, or Send Options
     * from another version, may give a text that does not parse; the encoded form still
     * holds the bytes the keeper has been sending: the old fields, then the options as they
     * are stored in $sendOptionsEncoded. '' when those cannot be told.
     *  - client-id "mac" (any case) -> default: type 1 + chaddr, as before;
     *  - empty client-id -> none: no option 61, as before;
     *  - any other client-id -> options, with dhcp-client-identifier "<text>":
     *    quoted, so it stays text bytes as before (never read as hex);
     *  - a vendor class -> a dhcp-class-identifier "<text>" line.
     *
     * @return array{clientIdentifier: string, sendOptions: string, sendOptionsEncoded: string}
     */
    public static function identity(
        string $vendorClass,
        string $clientId,
        string $sendOptions,
        string $sendOptionsEncoded = ''
    ): array {
        $lines = [];
        $options = [];
        if ($vendorClass !== '') {
            $lines[] = 'dhcp-class-identifier "' . $vendorClass . '"';
            $options[] = [60, $vendorClass];
        }
        if (strtolower(trim($clientId)) === self::LEGACY_CLIENT_ID_MAC) {
            $mode = 'default';
        } elseif ($clientId === '') {
            $mode = 'none';
        } else {
            $mode = 'options';
            $lines[] = 'dhcp-client-identifier "' . $clientId . '"';
            $options[] = [61, $clientId];
        }
        if (trim($sendOptions) !== '') {
            $lines[] = trim($sendOptions);
        }
        $encoded = array_filter([DhcpOptions::encodeSendOptions($options), $sendOptionsEncoded]);
        $readable = max([0, ...array_map(fn($option) => strlen($option[1]), $options)]) <= 255;
        if ($sendOptionsEncoded === '') {
            $more = DhcpOptions::parseSendOptions($sendOptions);
            $readable = $readable && !$more['errors'];
            $encoded = [DhcpOptions::encodeSendOptions(array_merge($options, $more['options']))];
        }
        return [
            'clientIdentifier' => $mode,
            'sendOptions' => implode("\n", $lines),
            'sendOptionsEncoded' => $readable ? implode(',', $encoded) : '',
        ];
    }
}
