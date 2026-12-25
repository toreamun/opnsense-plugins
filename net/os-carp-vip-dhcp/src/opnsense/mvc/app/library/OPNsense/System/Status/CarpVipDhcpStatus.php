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
    // How long a problem that a start or a role change passes through must last.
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

    /**
     * @return void
     */
    public function collectStatus()
    {
        try {
            $this->collectProblems();
        } catch (\Throwable $e) {
            // OPNsense collects every status in one script, with no guard of its own: an
            // exception from here would hide the messages of all the others too.
            $this->warn(sprintf(gettext('The CARP-VIP DHCP keepers could not be checked: %s'), $e->getMessage()));
        }
    }

    private function warn(string $message): void
    {
        $this->internalMessage = $message;
        $this->internalStatus = SystemStatusCode::WARNING;
    }

    private function collectProblems(): void
    {
        // A source-MAC rewrite whose removal could not be confirmed (send from the lease
        // MAC, experimental): the shell side and the keeper leave one marker file per node.
        // Its keeper may be disabled or deleted, so no heartbeat reports it. The next
        // removal that is confirmed, or a confirmed build or absence seen by its keeper,
        // clears it; an Apply on the Settings page tries every node of ours again.
        $unremoved = VmacEgressRules::unremovedNodes(
            glob(KeeperFiles::RUN_DIR . '/' . VmacEgressRules::UNREMOVED_MARKER_PREFIX . '*') ?: []
        );
        // Certain problems are told at once. Those that a start or a role change passes
        // through are told only when they last: the status is collected when somebody loads
        // a page, so nothing here knows how long they had lasted before the first look.
        $problems = [];
        $maybePassing = [];
        foreach ($this->keeperRecords() as $record) {
            $requestIp = $record['request'];
            $problem = $this->keeperProblem($requestIp, (int)($record['arpnudge'] ?? 0), $unremoved !== []);
            if ($problem !== null) {
                $text = sprintf('%s (%s)', $requestIp, $problem['reason']);
                if ($problem['certain']) {
                    $problems[] = $text;
                } else {
                    $maybePassing[] = $text;
                }
            }
        }
        foreach ($this->keepersWithoutCarpVip() as $carpVip) {
            $problems[] = sprintf(
                gettext('%s (its CARP VIP does not exist on this node)'),
                $carpVip
            );
        }
        if ($unremoved !== []) {
            $maybePassing[] = sprintf(
                gettext('source MAC rewrite %s could not be removed and may still be active; '
                    . 'Apply on the Settings page tries again'),
                implode(', ', $unremoved)
            );
        }

        if ($this->hasLasted($maybePassing !== [])) {
            $problems = array_merge($problems, $maybePassing);
        }
        if ($problems !== []) {
            $this->warn(sprintf(
                gettext('CARP-VIP DHCP lease keeper problem: %s. HA failover may not work until resolved. '
                    . 'See Interfaces: Virtual IPs DHCP: Status.'),
                implode(', ', $problems)
            ));
        }
    }

    /**
     * Whether a problem that may pass by itself has been there for ALERT_GRACE_SECS, counted
     * from the first time it was seen. No problem forgets that time.
     */
    private function hasLasted(bool $present): bool
    {
        if (!$present) {
            @unlink(self::PROBLEM_SINCE_FILE);
            return false;
        }
        $now = time();
        $since = (int)@file_get_contents(self::PROBLEM_SINCE_FILE);   // missing file -> 0
        if ($since <= 0 || $since > $now) {   // in the future: the clock was set back
            @file_put_contents(self::PROBLEM_SINCE_FILE, (string)$now);
            return false;
        }
        return $now - $since >= self::ALERT_GRACE_SECS;
    }

    /**
     * The enabled keepers in the configuration whose CARP VIP is gone (see KeeperHealth).
     *
     * @return list<string>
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
     *
     * @return list<array<string, string>>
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
     * A problem that is told at once.
     *
     * @return array{reason: string, certain: bool}
     */
    private static function certain(string $reason): array
    {
        return ['reason' => $reason, 'certain' => true];
    }

    /**
     * A problem that is told only when it lasts (see hasLasted).
     *
     * @return array{reason: string, certain: bool}
     */
    private static function maybePassing(string $reason): array
    {
        return ['reason' => $reason, 'certain' => false];
    }

    /**
     * The problem when the keeper has written no heartbeat since it started, or none for
     * too long; null when its last heartbeat says how it is now. The file outlives a stop,
     * so a heartbeat from before the start is from another run.
     *
     * @return array{reason: string, certain: bool}|null
     */
    private function heartbeatProblem(string $id, string $heartbeat): ?array
    {
        $now = time();
        $startedAt = (int)@filemtime(KeeperFiles::runFile($id, 'pid'));   // missing file -> 0
        if ($startedAt > $now) {
            $startedAt = 0;   // the clock was set back after the start: it cannot be compared
        }
        $writtenAt = (int)explode(' ', $heartbeat)[0];
        if ($heartbeat === '' || ($writtenAt > 0 && $writtenAt < $startedAt)) {
            $reason = gettext('no heartbeat');
            return $startedAt > 0 && $now - $startedAt > self::HEARTBEAT_STALE_SECS
                ? self::certain($reason) : self::maybePassing($reason);
        }
        $reason = gettext('daemon stalled (no fresh heartbeat)');
        if ($writtenAt > $now + self::HEARTBEAT_STALE_SECS) {
            return self::maybePassing($reason);   // the clock was set back: a running keeper soon writes again
        }
        return $now - $writtenAt > self::HEARTBEAT_STALE_SECS ? self::certain($reason) : null;
    }

    /**
     * null if the keeper is healthy, otherwise what is wrong and whether that is certain.
     * Mirrors the CARP service-status hook's heartbeat semantics (MISMATCH / bound==)
     * and adds staleness detection for a dead or stuck daemon.
     *
     * @return array{reason: string, certain: bool}|null
     */
    private function keeperProblem(string $requestIp, int $nudgeInterval, bool $unremovedReported): ?array
    {
        $id = KeeperFiles::keeperId($requestIp);
        $heartbeat = trim((string)@file_get_contents(KeeperFiles::runFile($id, 'hb')));   // missing file -> ''
        // The first one counts: a cause comes before what follows from it.
        $problem = $this->heartbeatProblem($id, $heartbeat) ?? $this->dhcpProblem($heartbeat);
        if ($problem !== null) {
            return $problem;
        }

        $rewrite = $this->rewriteProblem($heartbeat, $unremovedReported);
        $lease = $this->leaseProblem($heartbeat, $requestIp, $nudgeInterval);
        if ($rewrite !== null && $lease !== null && $lease['certain']) {
            // A rewrite that may still settle does not hold back that the lease is lost.
            return self::certain("{$rewrite['reason']}; {$lease['reason']}");
        }
        return $rewrite ?? $lease;
    }

    /**
     * What the keeper says is wrong with its DHCP, on either node.
     *
     * @return array{reason: string, certain: bool}|null
     */
    private function dhcpProblem(string $heartbeat): ?array
    {
        if (strpos($heartbeat, 'MISMATCH') !== false) {
            return self::certain(gettext('ISP handed a different address than the VIP'));
        }
        // Causes before their symptom, both shown on both nodes: a configuration
        // error stops all DHCP, and without the VLAN priority the ISP may not
        // answer, so both come before the lease checks.
        if (strpos($heartbeat, ' cfgerr=1') !== false) {
            return self::certain(gettext('configuration error, the keeper sends no DHCP (its log says why)'));
        }
        if (preg_match('/\bpcperr=(\S+)/', $heartbeat, $m)) {
            return self::certain(sprintf(
                gettext('VLAN priority not applied (%s), DHCP is sent without it'),
                $m[1]
            ));
        }
        return null;
    }

    /**
     * Send from the lease MAC while master (experimental; the token is there only when it is
     * on). A rewrite that could not be removed may still be active on any node; on the master
     * it must be active, or an ISP that checks the source MAC drops the traffic. On a backup a
     * refusal is shown on the Status page.
     *
     * @return array{reason: string, certain: bool}|null
     */
    private function rewriteProblem(string $heartbeat, bool $unremovedReported): ?array
    {
        // unknown on a confirmed master: the role was read but the CARP groups on the
        // interface were not, so the keeper builds nothing and removes the rewrite after a
        // few probes. (With an unreadable role the heartbeat has no master=1.)
        if (preg_match('/\bvmac=unknown\b/', $heartbeat) && $this->heartbeatIsMaster($heartbeat)) {
            return self::maybePassing(sprintf(
                gettext('source MAC rewrite on the master cannot be verified (%s)'),
                'unknown'
            ));
        }
        if (preg_match('/\bvmac=(refused|failed|unavailable):(\S+)/', $heartbeat, $m)) {
            if ($m[2] === 'teardown') {
                // The keeper leaves a marker too, and the marker's line names the node:
                // say it once. This line is for a marker that could not be written.
                if (!$unremovedReported) {
                    return self::maybePassing(
                        gettext('source MAC rewrite could not be removed and may still be active')
                    );
                }
            } elseif ($m[1] === 'unavailable' && $this->heartbeatIsMaster($heartbeat)) {
                // unavailable: the keeper could not read the graph, and it keeps one that
                // worked, so the rewrite may well be active; it cannot be confirmed.
                return self::maybePassing(sprintf(
                    gettext('source MAC rewrite on the master cannot be verified (%s)'),
                    $m[1] . ':' . $m[2]
                ));
            } elseif ($this->heartbeatIsMaster($heartbeat)) {
                return self::maybePassing(sprintf(
                    gettext('source MAC rewrite not active on the master (%s); '
                        . 'an ISP that checks the MAC drops its traffic'),
                    $m[1] . ':' . $m[2]
                ));
            }
        }
        return null;
    }

    /**
     * A master without its lease, or one whose gateway has stopped answering.
     *
     * @return array{reason: string, certain: bool}|null
     */
    private function leaseProblem(string $heartbeat, string $requestIp, int $nudgeInterval): ?array
    {
        if (strpos($heartbeat, 'bound=' . $requestIp . ' ') !== false) {
            $reason = $this->arpReachabilityReason($heartbeat, $nudgeInterval);
            // A new master still has the reply from its last time as master, until the gateway answers.
            return $reason === null ? null : self::maybePassing($reason);
        }
        // Not holding the requested lease is a fault only on the master (see
        // heartbeatIsMaster): a passive CARP backup holds no lease of its own.
        // demote_now is the keeper's own verdict: master, and without a lease for longer than
        // an acquire takes. Until then a master with no address is still acquiring. One with
        // another address has followed the ISP, and the VIP must soon have that address too.
        $acquiring = strpos($heartbeat, 'bound=- ') !== false && strpos($heartbeat, ' demote_now=0') !== false;
        if (!$this->heartbeatIsMaster($heartbeat) || $acquiring) {
            return null;
        }
        $reason = gettext('not holding the lease');
        return strpos($heartbeat, ' demote_now=1') !== false ? self::certain($reason) : self::maybePassing($reason);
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
