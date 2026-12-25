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
 * The WAN gateway entry a follow moves (follow_update.php). Plain functions on the
 * configuration array, no framework, so tests/php/test_wan_gateway.php runs them.
 */
final class WanGateway
{
    /**
     * Repoint the enabled IPv4 gateways on an interface from the old to the new address.
     *
     * The gateways live in the Gateways model since OPNsense 24.1; only a configuration
     * without any there uses the legacy list, as in the keeper.conf template. A leftover
     * legacy copy beside the model is not touched.
     *
     * An explicit monitor address equal to the old gateway moves with it, or dpinger
     * keeps probing the dead address and marks the gateway down. A gateway already on
     * the new address (a retry, or HA sync got there first) is reported too: its routing
     * may still have to be applied.
     *
     * @param array<string, mixed> $config
     * @return array{bool, bool} whether an entry was changed, and whether one was already on the new address
     */
    public static function repoint(array &$config, string $interface, string $oldGateway, string $newGateway): array
    {
        $changed = false;
        $alreadyMoved = false;
        $move = [$interface, $oldGateway, $newGateway];
        if (!empty($config['OPNsense']['Gateways']['gateway_item'])) {
            self::repointList($config['OPNsense']['Gateways']['gateway_item'], $move, $changed, $alreadyMoved);
        } elseif (!empty($config['gateways']['gateway_item'])) {
            self::repointList($config['gateways']['gateway_item'], $move, $changed, $alreadyMoved);
        }
        return [$changed, $alreadyMoved];
    }

    /**
     * @param array{string, string, string} $move interface, old gateway, new gateway
     */
    private static function repointList(mixed &$items, array $move, bool &$changed, bool &$alreadyMoved): void
    {
        if (!is_array($items)) {
            return;
        }
        list($interface, $oldGateway, $newGateway) = $move;

        // Accept a single entry that is not in a list too (config.inc makes it a list).
        if (isset($items['@attributes']) || isset($items['gateway']) || isset($items['interface'])) {
            $items = [$items];
        }
        foreach ($items as $i => $item) {
            if (
                !is_array($item) || ($item['interface'] ?? '') !== $interface
                || ($item['ipprotocol'] ?? 'inet') !== 'inet' || ($item['disabled'] ?? '0') === '1'
            ) {
                continue;
            }
            if (($item['gateway'] ?? '') === $oldGateway) {
                $items[$i]['gateway'] = $newGateway;
                $changed = true;
            } elseif (($item['gateway'] ?? '') === $newGateway) {
                $alreadyMoved = true;
            } else {
                continue;
            }
            // Also on a gateway already moved: it may have been corrected by hand
            // without its monitor.
            if (($item['monitor'] ?? '') === $oldGateway) {
                $items[$i]['monitor'] = $newGateway;
                $changed = true;
            }
        }
    }
}
