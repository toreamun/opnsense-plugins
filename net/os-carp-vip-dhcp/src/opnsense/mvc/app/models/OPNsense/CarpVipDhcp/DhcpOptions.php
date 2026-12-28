<?php

/*
 * Copyright (C) 2026 Tore Amundsen
 * Copyright (C) 2026 Deciso B.V.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\CarpVipDhcp;

/**
 * The DHCP Send Options and Request Options syntax of the interface page
 * (core's Dhcp4SendOptionsField / Dhcp4RequestOptionsField), turned into the
 * bytes the keeper sends. Plain PHP with no OPNsense dependency: the model uses
 * it to validate and to fill the *Encoded fields, and a php script tests it in CI.
 *
 * Send Options: one option per line, "name value". The value is text in double
 * quotes, or for a format-X option also colon-separated hex (01:00:5e). Only
 * text (t) and text-or-hex (X) options are supported; the keeper does not
 * encode addresses, numbers or lists. Request Options: one option name per line.
 */
class DhcpOptions
{
    /** The largest value one option can carry: its length field is one byte. */
    private const MAX_OPTION_BYTES = 255;

    /**
     * Codes Send Options must not set: the DHCP protocol fields the keeper
     * itself owns (requested address, lease time, overload, message type,
     * server identifier, parameter request list), the
     * relay agent option, pad/end, and the hostname (the Hostname field).
     */
    private const REFUSED_CODES = [
        0 => 'pad',
        12 => 'host-name (option 12) is set by the Hostname field',
        50 => 'the keeper sets the requested address (option 50)',
        51 => 'the keeper sets the lease time (option 51)',
        52 => 'option overload (option 52) is not supported',
        53 => 'the keeper sets the message type (option 53)',
        54 => 'the keeper sets the server identifier (option 54)',
        55 => 'use Request Options for the parameter request list (option 55)',
        82 => 'the relay agent option (option 82) is for relays, not clients',
        255 => 'end',
    ];

    /** Characters allowed in a value: core's set plus "/" and minus "\". */
    private const VALUE_CHARS_PATTERN = '/^[a-zA-Z0-9 .,:_+\-\/]*$/D';

    /** Colon-separated hex octets, one or two digits each, as dhclient reads them. */
    private const HEX_VALUE_PATTERN = '/^[0-9a-fA-F]{1,2}(:[0-9a-fA-F]{1,2})*$/D';

    /**
     * Option name => [code, dhclient format]; the code is the position in core's
     * list. A code without a row is named option-N, format X (see option()).
     * Copied from opnsense/core (Deciso B.V., BSD-2, see the header)
     * src/opnsense/mvc/app/models/OPNsense/Interfaces/FieldTypes/Dhcp4SendOptionsField.php
     * at commit 05a5ab8f83a697cca893554e8ebd2c65764271e8, which lists the options
     * of FreeBSD dhclient (sbin/dhclient/tables.c).
     *
     * @var array<string, array{int, string}>
     */
    private static array $optionsByName = [
        'subnet-mask' => [1, 'I'],
        'time-offset' => [2, 'l'],
        'routers' => [3, 'IA'],
        'time-servers' => [4, 'IA'],
        'ien116-name-servers' => [5, 'IA'],
        'domain-name-servers' => [6, 'IA'],
        'log-servers' => [7, 'IA'],
        'cookie-servers' => [8, 'IA'],
        'lpr-servers' => [9, 'IA'],
        'impress-servers' => [10, 'IA'],
        'resource-location-servers' => [11, 'IA'],
        'host-name' => [12, 't'],
        'boot-size' => [13, 'S'],
        'merit-dump' => [14, 't'],
        'domain-name' => [15, 't'],
        'swap-server' => [16, 'I'],
        'root-path' => [17, 't'],
        'extensions-path' => [18, 't'],
        'ip-forwarding' => [19, 'f'],
        'non-local-source-routing' => [20, 'f'],
        'policy-filter' => [21, 'IIA'],
        'max-dgram-reassembly' => [22, 'S'],
        'default-ip-ttl' => [23, 'B'],
        'path-mtu-aging-timeout' => [24, 'L'],
        'path-mtu-plateau-table' => [25, 'SA'],
        'interface-mtu' => [26, 'S'],
        'all-subnets-local' => [27, 'f'],
        'broadcast-address' => [28, 'I'],
        'perform-mask-discovery' => [29, 'f'],
        'mask-supplier' => [30, 'f'],
        'router-discovery' => [31, 'f'],
        'router-solicitation-address' => [32, 'I'],
        'static-routes' => [33, 'IIA'],
        'trailer-encapsulation' => [34, 'f'],
        'arp-cache-timeout' => [35, 'L'],
        'ieee802-3-encapsulation' => [36, 'f'],
        'default-tcp-ttl' => [37, 'B'],
        'tcp-keepalive-interval' => [38, 'L'],
        'tcp-keepalive-garbage' => [39, 'f'],
        'nis-domain' => [40, 't'],
        'nis-servers' => [41, 'IA'],
        'ntp-servers' => [42, 'IA'],
        'vendor-encapsulated-options' => [43, 'X'],
        'netbios-name-servers' => [44, 'IA'],
        'netbios-dd-server' => [45, 'IA'],
        'netbios-node-type' => [46, 'B'],
        'netbios-scope' => [47, 't'],
        'font-servers' => [48, 'IA'],
        'x-display-manager' => [49, 'IA'],
        'dhcp-requested-address' => [50, 'I'],
        'dhcp-lease-time' => [51, 'L'],
        'dhcp-option-overload' => [52, 'B'],
        'dhcp-message-type' => [53, 'B'],
        'dhcp-server-identifier' => [54, 'I'],
        'dhcp-parameter-request-list' => [55, 'BA'],
        'dhcp-message' => [56, 't'],
        'dhcp-max-message-size' => [57, 'S'],
        'dhcp-renewal-time' => [58, 'L'],
        'dhcp-rebinding-time' => [59, 'L'],
        'dhcp-class-identifier' => [60, 't'],
        'dhcp-client-identifier' => [61, 'X'],
        'nisplus-domain' => [64, 't'],
        'nisplus-servers' => [65, 'IA'],
        'tftp-server-name' => [66, 't'],
        'bootfile-name' => [67, 't'],
        'mobile-ip-home-agent' => [68, 'IA'],
        'smtp-server' => [69, 'IA'],
        'pop-server' => [70, 'IA'],
        'nntp-server' => [71, 'IA'],
        'www-server' => [72, 'IA'],
        'finger-server' => [73, 'IA'],
        'irc-server' => [74, 'IA'],
        'streettalk-server' => [75, 'IA'],
        'streettalk-directory-assistance-server' => [76, 'IA'],
        'user-class' => [77, 't'],
        'nds-servers' => [85, 'IA'],
        'nds-tree-name' => [86, 'X'],
        'nds-context' => [87, 'X'],
        'url' => [114, 't'],
        'domain-search' => [119, 't'],
        'classless-routes' => [121, 'BA'],
    ];

    /**
     * Parse Send Options text. $extraRefusedCodes maps more codes to the reason they
     * are refused (options another field of the keeper sets). Returns
     * ['options' => [[code, bytes], ...] in the order given, 'errors' => [message, ...]].
     *
     * @param array<int, string> $extraRefusedCodes
     * @return array{options: list<array{int, string}>, errors: list<string>}
     */
    public static function parseSendOptions(string $text, array $extraRefusedCodes = []): array
    {
        $options = [];
        $errors = [];
        $seen = [];
        foreach (self::lines($text) as $line) {
            if (preg_match('/^send\s/i', $line) || substr($line, -1) === ';') {
                $errors[] = sprintf("%s: remove 'send' and the ';'. Enter one option per line as: name value.", $line);
                continue;
            }
            $parts = preg_split('/\s+/', $line, 2);
            $name = $parts[0];
            $option = self::option($name);
            if ($option === null) {
                $errors[] = self::unknownNameError($name);
                continue;
            }
            list($code, $format) = $option;
            $reason = self::REFUSED_CODES[$code] ?? $extraRefusedCodes[$code] ?? null;
            if ($reason !== null) {
                $errors[] = sprintf('%s: %s.', $name, $reason);
                continue;
            }
            list($bytes, $error) = self::parseValueBytes($name, $code, $format, $parts[1] ?? '');
            if ($error === null && isset($seen[$code])) {
                $error = sprintf('Option %d (%s) is set more than once.', $code, $name);
            }
            if ($error !== null) {
                $errors[] = $error;
                continue;
            }
            $seen[$code] = true;
            $options[] = [$code, $bytes];
        }
        return ['options' => $options, 'errors' => $errors];
    }

    /**
     * Parse Request Options text: one option name per line. Returns
     * ['codes' => [code, ...] in the order given without duplicates, 'errors' => [...]].
     *
     * @return array{codes: list<int>, errors: list<string>}
     */
    public static function parseRequestOptions(string $text): array
    {
        $codes = [];
        $errors = [];
        foreach (self::lines($text) as $line) {
            if (strpos($line, ',') !== false || preg_match('/\s/', $line)) {
                $errors[] = sprintf('%s: Request Options takes one option name per line, no commas.', $line);
                continue;
            }
            $option = self::option($line);
            if ($option === null) {
                $errors[] = self::unknownNameError($line);
            } elseif (!in_array($option[0], $codes, true)) {
                $codes[] = $option[0];
            }
        }
        return ['codes' => $codes, 'errors' => $errors];
    }

    /**
     * keeper.conf form of parsed send options: "code:hex,code:hex" (lowercase hex).
     *
     * @param list<array{int, string}> $options
     */
    public static function encodeSendOptions(array $options): string
    {
        $fields = [];
        foreach ($options as $option) {
            $fields[] = $option[0] . ':' . bin2hex($option[1]);
        }
        return implode(',', $fields);
    }

    /**
     * The code and format of an option name, or null when the name is unknown.
     *
     * @return array{int, string}|null
     */
    private static function option(string $name): ?array
    {
        if (isset(self::$optionsByName[$name])) {
            return self::$optionsByName[$name];
        }
        // Core has option-N only for a code with no name of its own.
        if (!preg_match('/^option-([1-9]\d{0,2})$/D', $name, $m)) {
            return null;
        }
        $code = (int)$m[1];
        $named = in_array($code, array_column(self::$optionsByName, 0), true);
        return $code <= 254 && !$named ? [$code, 'X'] : null;
    }

    /**
     * Trimmed, non-empty lines (any of \r\n, \n, \r ends a line).
     *
     * @return list<string>
     */
    private static function lines(string $text): array
    {
        $out = [];
        foreach (preg_split('/\r\n|\r|\n/', $text) as $line) {
            $line = trim($line);
            if ($line !== '') {
                $out[] = $line;
            }
        }
        return $out;
    }

    /** The message for a name that is not in the option table. */
    private static function unknownNameError(string $name): string
    {
        return sprintf("Unknown option name '%s'. Use the names from the interface page, or option-N.", $name);
    }

    /**
     * [bytes, null] for one option value, or [null, message]. Text is one pair of
     * double quotes around allowed characters; a format-X option also takes
     * colon-separated hex. Other formats are refused.
     *
     * @return array{string, null}|array{null, string}
     */
    private static function parseValueBytes(string $name, int $code, string $format, string $value): array
    {
        if ($format !== 't' && $format !== 'X') {
            return [null, sprintf("Option '%s' (format %s) is not supported in Send Options yet.", $name, $format)];
        }
        if ($value === '') {
            return [null, sprintf('%s: no value.', $name)];
        }
        if (strpos($value, '\\') !== false) {
            return [null, sprintf('%s: backslash is not supported in values yet.', $name)];
        }
        $quoted = strlen($value) >= 2 && $value[0] === '"' && substr($value, -1) === '"';
        $inner = $quoted ? substr($value, 1, -1) : $value;
        if (strpos($inner, '"') !== false) {
            return [null, sprintf('%s: a value has one pair of double quotes around the whole text.', $name)];
        }
        if (!preg_match(self::VALUE_CHARS_PATTERN, $inner)) {
            return [null, sprintf(
                '%s: character not supported yet. Allowed: letters, digits, space and . , : _ + - /',
                $name
            )];
        }
        if ($quoted) {
            $bytes = $inner;
        } elseif ($format === 't') {
            return [null, sprintf(
                'Option %d is %s, a text option: write %s "..." with the text in quotes. '
                . 'Hex for text options is not supported yet.',
                $code,
                $name,
                $name
            )];
        } elseif (preg_match(self::HEX_VALUE_PATTERN, $inner)) {
            $bytes = '';
            foreach (explode(':', $inner) as $octet) {
                $bytes .= chr(hexdec($octet));
            }
        } else {
            return [null, sprintf('%s: the value is neither text in quotes nor colon-separated hex.', $name)];
        }
        if ($bytes === '') {
            return [null, sprintf('%s: no value.', $name)];
        }
        if (strlen($bytes) > self::MAX_OPTION_BYTES) {
            return [null, sprintf(
                'Option %d (%s) is %d bytes; one option holds at most %d.',
                $code,
                $name,
                strlen($bytes),
                self::MAX_OPTION_BYTES
            )];
        }
        return [$bytes, null];
    }
}
