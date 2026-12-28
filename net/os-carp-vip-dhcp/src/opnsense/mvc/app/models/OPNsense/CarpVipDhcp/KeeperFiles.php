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
 * A keeper's id, the names of its run files and the path of keeper.conf, for every PHP caller (the service
 * registration, the status banner, the follow update). keeperconf.py and keeperconf.sh
 * are the Python and shell counterparts; tests/php/test_keeper_files.php and
 * tests/test_keeper_files.py hold all three to the same names (tests/keeper_files_cases.json),
 * and tests/test_seams.py keeps PHP to this one copy. Plain functions, no framework.
 */
final class KeeperFiles
{
    public const RUN_DIR = '/var/run';
    public const KEEPER_CONF = '/usr/local/etc/carpvipdhcp/keeper.conf';

    /**
     * The keeper's filesystem-safe id: every character of its request address but
     * [A-Za-z0-9] made '_'.
     */
    public static function keeperId(string $requestIp): string
    {
        return preg_replace('/[^A-Za-z0-9]/', '_', $requestIp);
    }

    /**
     * The path of one of a keeper's run files: kind 'pid' (the supervisor's),
     * 'child.pid' (the keeper's own) or 'hb' (its heartbeat).
     */
    public static function runFile(string $id, string $kind): string
    {
        return self::RUN_DIR . "/carpvipdhcp-{$id}.{$kind}";
    }
}
