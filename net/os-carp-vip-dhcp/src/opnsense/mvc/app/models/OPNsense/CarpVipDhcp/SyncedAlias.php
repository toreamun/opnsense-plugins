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

use OPNsense\Core\Config;

/**
 * The firewall Host alias that follows a keeper's address (scripts/.../manage_alias.php).
 */
class SyncedAlias
{
    /** Stands in the description of every alias the sync has made or taken over. */
    private const MARKER = 'os-carp-vip-dhcp';

    public const DESCRIPTION = 'Managed by os-carp-vip-dhcp (current CARP VIP address)';

    /**
     * Whether an alias with this description is the plugin's own.
     */
    public static function isOurs(string $description): bool
    {
        return str_contains($description, self::MARKER);
    }

    /**
     * Whether a sync would overwrite an alias somebody else made: a Host alias of that name
     * without the marker. Any other type is left alone.
     */
    public static function wouldTakeOver(string $name): bool
    {
        if ($name === '') {
            return false;
        }
        foreach (Config::getInstance()->object()->OPNsense->Firewall->Alias->aliases->alias ?? [] as $alias) {
            if ((string)$alias->name === $name) {
                return (string)$alias->type === 'host' && !self::isOurs((string)$alias->description);
            }
        }
        return false;
    }
}
