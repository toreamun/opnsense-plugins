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
 * What a keeper asks follow_update.php for: the old and the new address, and, when the
 * lease has another network than the configuration, the old and the new gateway and the new
 * prefix length. Null is a part that does not change. The addresses are the same when only
 * the network changes.
 */
final class FollowRequest
{
    private function __construct(
        public readonly string $oldIp,
        public readonly string $newIp,
        public readonly ?string $oldGateway,
        public readonly ?string $newGateway,
        public readonly ?int $newBits
    ) {
    }

    /**
     * @param list<string> $argv the script's name, <old_ip> <new_ip> [<old_gw> <new_gw> <new_bits>]
     * @throws \InvalidArgumentException when an argument is missing or cannot be used
     */
    public static function fromArguments(array $argv): self
    {
        if (count($argv) < 3) {
            throw new \InvalidArgumentException('usage: follow_update.php <old_ip> <new_ip>');
        }
        list(, $oldIp, $newIp) = $argv;
        foreach ([$oldIp, $newIp] as $ip) {
            if (!self::isIpv4($ip)) {
                throw new \InvalidArgumentException("invalid IPv4 argument: {$ip}");
            }
        }

        $oldGateway = self::optional($argv, 3);
        $newGateway = self::optional($argv, 4);
        if ($oldGateway !== null || $newGateway !== null) {
            foreach ([$oldGateway, $newGateway] as $gateway) {
                if ($gateway === null || !self::isIpv4($gateway)) {
                    throw new \InvalidArgumentException('invalid gateway argument: ' . ($gateway ?? '(missing)'));
                }
            }
        }

        $bits = self::optional($argv, 5);
        if ($bits !== null && ((string)(int)$bits !== $bits || (int)$bits < 1 || (int)$bits > 32)) {
            throw new \InvalidArgumentException("invalid prefix bits: {$bits}");
        }
        return new self($oldIp, $newIp, $oldGateway, $newGateway, $bits === null ? null : (int)$bits);
    }

    /** Whether the address itself changes, not only its network. */
    public function movesAddress(): bool
    {
        return $this->oldIp !== $this->newIp;
    }

    public function changesNothing(): bool
    {
        return !$this->movesAddress() && $this->newGateway === null && $this->newBits === null;
    }

    /**
     * An argument that may be left out. The configd action always passes five and pads a
     * shorter call with empty strings; the daemon sends "-" for a part that does not change
     * (configctl drops an empty argument).
     *
     * @param list<string> $argv
     */
    private static function optional(array $argv, int $position): ?string
    {
        $value = $argv[$position] ?? '';
        return $value === '' || $value === '-' ? null : $value;
    }

    private static function isIpv4(string $value): bool
    {
        return filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    }
}
