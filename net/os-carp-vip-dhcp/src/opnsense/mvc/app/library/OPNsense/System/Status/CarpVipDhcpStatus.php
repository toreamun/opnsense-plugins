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

namespace OPNsense\System\Status;

use OPNsense\CarpVipDhcp\KeeperFiles;
use OPNsense\CarpVipDhcp\KeeperHealth;
use OPNsense\CarpVipDhcp\VmacEgressRules;
use OPNsense\Core\Config;
use OPNsense\System\AbstractStatus;
use OPNsense\System\SystemStatusCode;

/**
 * Raise a dashboard banner when a CARP-VIP DHCP lease keeper stops holding its
 * lease. Pull-based: core polls collectStatus(); the banner clears by itself
 * once every keeper is healthy again. The keeper daemon needs no changes -- we
 * read the heartbeat files it already writes (the same signals the CARP
 * service-status hook uses), plus a grace period so a reboot or a keeper
 * restart does not flash a false alarm.
 */
class CarpVipDhcpStatus extends AbstractStatus
{
    private const KEEPER_CONF = '/usr/local/etc/carpvipdhcp/keeper.conf';
    private const PROBLEM_SINCE_FILE = '/var/run/carpvipdhcp-notice.state';
    // A healthy keeper rewrites its heartbeat every ~30s; the largest legitimate
    // gap is a failed acquire and its backoff, a few minutes at worst. 600s
    // reliably means a stalled daemon (the CARP hook uses the same limit).
    private const HEARTBEAT_STALE_SECS = 600;
    // Only alert once a problem has persisted this long, to ride out restarts.
    private const ALERT_GRACE_SECS = 300;

    public function __construct()
    {
        $this->internalPriority = 2;
        $this->internalPersistent = false;
        $this->internalIsBanner = true;
        $this->internalScope = ['*'];
        $this->internalTitle = gettext('CARP-VIP DHCP');
        $this->internalLocation = '/ui/carpvipdhcp/';
    }

    public function collectStatus()
    {
        // A source-MAC rewrite whose removal could not be confirmed (send from the lease
        // MAC, experimental): the shell side and the keeper leave one marker file per node.
        // Its keeper may be disabled or deleted, so no heartbeat reports it. The next
        // removal that is confirmed, or a confirmed build or absence seen by its keeper,
        // clears it; an Apply on the Settings page tries every node of ours again.
        $unremoved = VmacEgressRules::unremovedNodes(
            glob(KeeperFiles::RUN_DIR . '/' . VmacEgressRules::UNREMOVED_MARKER_PREFIX . '*') ?: []
        );
        $problems = [];
        foreach ($this->keeperRecords() as $record) {
            $requestIp = $record['request'];
            $reason = $this->unhealthyReason($requestIp, (int)($record['arpnudge'] ?? 0), $unremoved !== []);
            if ($reason !== null) {
                $problems[] = sprintf('%s (%s)', $requestIp, $reason);
            }
        }
        foreach ($this->keepersWithoutCarpVip() as $carpVip) {
            $problems[] = sprintf(
                gettext('%s (its CARP VIP does not exist on this node)'),
                $carpVip
            );
        }
        if ($unremoved !== []) {
            $problems[] = sprintf(
                gettext('source MAC rewrite %s could not be removed and may still be active; '
                    . 'Apply on the Settings page tries again'),
                implode(', ', $unremoved)
            );
        }

        if (empty($problems)) {
            @unlink(self::PROBLEM_SINCE_FILE);
            return;
        }

        // Debounce against the wall clock (survives irregular polling): record
        // when the problem was first seen, alert only once it outlasts ALERT_GRACE_SECS.
        // This also rides out the normal acquire/re-acquire window, where the
        // keeper legitimately publishes bound=- (which reads as "not holding").
        $now = time();
        $since = (int)@file_get_contents(self::PROBLEM_SINCE_FILE);   // missing file -> 0
        if ($since <= 0) {
            @file_put_contents(self::PROBLEM_SINCE_FILE, (string)$now);
            return;
        }
        if ($now - $since < self::ALERT_GRACE_SECS) {
            return;
        }

        $this->internalMessage = sprintf(
            gettext('CARP-VIP DHCP lease keeper problem: %s. HA failover may not work until resolved. '
                . 'See Interfaces: Virtual IPs DHCP: Status.'),
            implode(', ', $problems)
        );
        $this->internalStatus = SystemStatusCode::WARNING;
    }

    /**
     * The enabled keepers in the configuration whose CARP VIP is gone (see KeeperHealth).
     */
    private function keepersWithoutCarpVip(): array
    {
        $config = Config::getInstance()->object();
        $keepers = [];
        foreach ($config->OPNsense->CarpVipDhcp->keepers->keeper ?? [] as $keeper) {
            $keepers[] = ['enabled' => (string)$keeper->enabled === '1', 'carpVip' => (string)$keeper->carpVip];
        }
        $vips = [];
        foreach ($config->virtualip->vip ?? [] as $vip) {
            $vips[] = ['mode' => (string)$vip->mode, 'subnet' => (string)$vip->subnet];
        }
        return KeeperHealth::keepersWithoutCarpVip($keepers, $vips);
    }

    /**
     * The keeper.conf record of every enabled keeper, as [key => value]. keeper.conf only
     * lists enabled, resolvable keepers, so each line is one that should be up.
     */
    private function keeperRecords(): array
    {
        $records = [];
        $lines = @file(self::KEEPER_CONF, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return $records;
        }
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            // keeper.conf is one keeper per line, pipe-separated key=value fields
            // in no fixed order (see the template and keeperconf.py). A line with no
            // request (or an empty one) is skipped, matching read_keeper_records and
            // the rc.d reader.
            $record = [];
            foreach (explode('|', $line) as $field) {
                $parts = explode('=', $field, 2);
                if (count($parts) === 2) {
                    $record[$parts[0]] = $parts[1];
                }
            }
            if (($record['request'] ?? '') !== '') {
                $records[] = $record;
            }
        }
        return $records;
    }

    /**
     * null if the keeper is healthy, otherwise a short reason. Mirrors the CARP
     * service-status hook's heartbeat semantics (MISMATCH / bound==)
     * and adds staleness detection for a dead or stuck daemon.
     */
    private function unhealthyReason(string $requestIp, int $nudgeInterval, bool $unremovedReported): ?string
    {
        $hbFile = KeeperFiles::runFile(KeeperFiles::keeperId($requestIp), 'hb');
        $heartbeat = trim((string)@file_get_contents($hbFile));   // missing file -> ''
        if ($heartbeat === '') {
            return gettext('no heartbeat');
        }
        $epoch = (int)explode(' ', $heartbeat)[0];
        if ($epoch <= 0 || (time() - $epoch) > self::HEARTBEAT_STALE_SECS) {
            return gettext('daemon stalled (no fresh heartbeat)');
        }
        if (strpos($heartbeat, 'MISMATCH') !== false) {
            return gettext('ISP handed a different address than the VIP');
        }
        // Causes before their symptom, both shown on both nodes: a configuration
        // error stops all DHCP, and without the VLAN priority the ISP may not
        // answer, so both come before the lease checks.
        if (strpos($heartbeat, ' cfgerr=1') !== false) {
            return gettext('configuration error, the keeper sends no DHCP (its log says why)');
        }
        if (preg_match('/\bpcperr=(\S+)/', $heartbeat, $m)) {
            return sprintf(
                gettext('VLAN priority not applied (%s), DHCP is sent without it'),
                $m[1]
            );
        }
        // Send from the lease MAC while master (experimental; the token is there only
        // when it is on). A rewrite that could not be removed may still be active on
        // any node; on the master it must be active, or an ISP that checks the source
        // MAC drops the traffic. On a backup a refusal is shown on the Status page.
        // unknown on a confirmed master: the role was read but the CARP groups on the
        // interface were not, so the keeper builds nothing and removes the rewrite after a
        // few probes. (With an unreadable role the heartbeat has no master=1.)
        if (preg_match('/\bvmac=unknown\b/', $heartbeat) && $this->heartbeatIsMaster($heartbeat)) {
            return sprintf(gettext('source MAC rewrite on the master cannot be verified (%s)'), 'unknown');
        }
        if (preg_match('/\bvmac=(refused|failed|unavailable):(\S+)/', $heartbeat, $m)) {
            if ($m[2] === 'teardown') {
                // The keeper leaves a marker too, and the marker's line names the node:
                // say it once. This line is for a marker that could not be written.
                if (!$unremovedReported) {
                    return gettext('source MAC rewrite could not be removed and may still be active');
                }
            } elseif ($m[1] === 'unavailable' && $this->heartbeatIsMaster($heartbeat)) {
                // unavailable: the keeper could not read the graph, and it keeps one that
                // worked, so the rewrite may well be active; it cannot be confirmed.
                return sprintf(
                    gettext('source MAC rewrite on the master cannot be verified (%s)'),
                    $m[1] . ':' . $m[2]
                );
            } elseif ($this->heartbeatIsMaster($heartbeat)) {
                return sprintf(
                    gettext('source MAC rewrite not active on the master (%s); '
                        . 'an ISP that checks the MAC drops its traffic'),
                    $m[1] . ':' . $m[2]
                );
            }
        }
        if (strpos($heartbeat, 'bound=' . $requestIp . ' ') !== false) {
            return $this->arpReachabilityReason($heartbeat, $nudgeInterval);
        }
        // Not holding the requested lease is a fault only on the master (see
        // heartbeatIsMaster): a passive CARP backup holds no lease of its own.
        if ($this->heartbeatIsMaster($heartbeat)) {
            return gettext('not holding the lease');
        }
        return null;
    }

    /**
     * Whether the keeper's heartbeat reports it is the CARP master (master=1).
     * Lease-holding faults (a not-held lease, a gateway that stopped answering ARP)
     * are judged only on the master: a passive backup transmits no DHCP, nudges
     * nothing and holds no lease of its own, so those states are its normal, healthy
     * condition. An absent marker (an older keeper, or before the first CARP probe)
     * reads as "not confirmed master" and is likewise not faulted.
     */
    private function heartbeatIsMaster(string $heartbeat): bool
    {
        return strpos($heartbeat, ' master=1') !== false;
    }

    /**
     * The keeper holds its lease -- but if it is also driving ARP nudges and the
     * gateway, having answered before (arpok>0), has since gone silent for
     * several nudges (KeeperHealth::arpReplyStaleSecs), the return path is likely blackholed. That is the flagship
     * failure mode the nudge exists to prevent, and it is otherwise invisible on
     * the dashboard (CARP still masters, the lease is still held). We ignore
     * arpok==0 (never seen): freshly acquired, or a NIC that drops the unicast
     * reply (the promiscuous-listen fallback) -- flagging it would cry wolf.
     *
     * Only judged on the CARP master (heartbeat master=1). Only the master nudges,
     * so on a backup arpok freezes at its last master-era reply; a stale value
     * there is not a fault (the backup is healthy and failover-ready), and judging
     * it raised a false banner on every node that had once been master. An absent
     * master token (an older keeper, or before the first CARP probe) is likewise
     * treated as "not confirmed master" and not judged.
     */
    private function arpReachabilityReason(string $heartbeat, int $nudgeInterval): ?string
    {
        if (!$this->heartbeatIsMaster($heartbeat)) {
            return null;   // not the CARP master -> arpok is not a return-path signal here
        }
        if (strpos($heartbeat, ' nudge=') === false) {
            return null;   // ARP nudge not enabled for this keeper -> no signal to judge
        }
        if (!preg_match('/\barpok=(\d+)/', $heartbeat, $m)) {
            return null;
        }
        $arpok = (int)$m[1];
        if ($arpok > 0 && (time() - $arpok) > KeeperHealth::arpReplyStaleSecs($nudgeInterval)) {
            return gettext('gateway stopped answering ARP (return path may be blackholed)');
        }
        return null;
    }
}
