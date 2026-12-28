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

namespace OPNsense\CarpVipDhcp\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;

/**
 * Diagnostics API: the keepers' runtime state and log, parsed by root configd scripts, and
 * the actions of the Status and Log pages.
 */
class DiagnosticsController extends ApiControllerBase
{
    use DeniesReadOnlyUser;

    /**
     * Return keeper status as a structured payload.
     * @return array<string, mixed>
     */
    public function statusAction()
    {
        $raw = trim((new Backend())->configdRun('carpvipdhcp diag'));
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            return ['error' => 'no data'];
        }
        return $data;
    }

    /**
     * Return parsed daemon log records for a searchable/sortable bootgrid,
     * optionally filtered by level.
     * @return array<string, mixed>
     * @throws UserException when the log could not be read, which is not an empty log
     */
    public function logAction()
    {
        $records = json_decode(trim((new Backend())->configdRun('carpvipdhcp log')), true);
        if (!is_array($records)) {
            throw new UserException(gettext('The keeper log could not be read.'), gettext('Keeper log'));
        }
        // A severity threshold ("this level and above"); empty shows everything.
        $level = $this->request->getPost('level', 'striptags', '');
        $levelFilter = null;
        if (!empty($level)) {
            $ranks = ['DEBUG' => 10, 'INFO' => 20, 'WARNING' => 30, 'ERROR' => 40, 'CRITICAL' => 50];
            $min = $ranks[$level] ?? 0;
            $levelFilter = function ($record) use ($ranks, $min) {
                return ($ranks[$record['level'] ?? ''] ?? 0) >= $min;
            };
        }
        // No default sort key (null): searchRecordsetBase sorts only ascending on it, oldest
        // first. This keeps logparse.py's newest-first order until a header is clicked.
        return $this->searchRecordsetBase(
            $records,
            ['timestamp', 'keeper', 'vhid', 'level', 'message'],
            null,
            $levelFilter
        );
    }

    /**
     * Clear the keeper logs and their rotated files (POST-only, state-changing).
     * @return array<string, mixed>
     * @throws UserException when a log could not be cleared, or the user may only read
     */
    public function clearLogAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        if (trim((string)(new Backend())->configdRun('carpvipdhcp clear_log')) !== 'OK') {
            throw new UserException(gettext('The keeper logs could not be cleared.'), gettext('Keeper log'));
        }
        return ['status' => 'ok'];
    }

    /**
     * Ask a keeper to send an immediate ARP nudge (POST-only, state-changing).
     * @param string $requestIp the keeper's request address (IPv4)
     * @return array<string, mixed>
     */
    public function nudgeAction($requestIp = '')
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        // nudge_now.sh maps the address to [A-Za-z0-9_] as a second line of defence.
        if (filter_var((string)$requestIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            return ['status' => 'invalid'];
        }
        $raw = trim((string)(new Backend())->configdpRun('carpvipdhcp nudge', [$requestIp]));
        $data = json_decode($raw, true);
        return is_array($data) ? $data : ['status' => 'failed'];
    }
}
