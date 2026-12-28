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
 * Raise a dashboard banner when a CARP-VIP DHCP lease keeper stops holding its lease, from
 * the heartbeat files that the CARP service-status hook reads too. Core polls
 * collectStatus(), so the banner clears by itself once every keeper is healthy again. A
 * grace period keeps a reboot or a keeper restart from flashing a false alarm.
 */
class CarpVipDhcpStatus extends AbstractStatus
{
    private const PROBLEM_SINCE_FILE = '/var/run/carpvipdhcp-notice.state';
    /** What the leftover source-MAC rewrite is noted as there; the keepers are noted by address. */
    private const REWRITE = 'rewrite';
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
        $records = $this->keeperRecords();
        foreach ($records as $record) {
            $requestIp = $record['request'];
            $problem = $this->keeperProblem($requestIp, (int)($record['arpnudge'] ?? 0), $unremoved !== []);
            if ($problem !== null) {
                $text = sprintf('%s (%s)', $requestIp, $problem['reason']);
                if ($problem['certain']) {
                    $problems[] = $text;
                } else {
                    $maybePassing[$requestIp] = $text;
                }
            }
        }
        [$keepers, $vips] = $this->configured();
        // The cause, instead of what the keeper says that follows from it.
        foreach (KeeperHealth::unapplied($keepers, $vips, $records) as $carpVip => $what) {
            $reason = $what === 'vhid'
                ? gettext('its VHID was changed; press Apply on the Settings page')
                : gettext('enabled, but not running on this node; press Apply on the Settings page. If that does not help, check the interface of its VIP');
            $maybePassing[$carpVip] = "$carpVip ($reason)";
        }
        foreach (KeeperHealth::keepersWithoutCarpVip($keepers, $vips) as $carpVip) {
            $problems[] = sprintf(
                gettext('%s (its CARP VIP does not exist on this node)'),
                $carpVip
            );
        }
        if ($unremoved !== []) {
            $maybePassing[self::REWRITE] = sprintf(
                gettext('source MAC rewrite %s could not be removed and may still be active; '
                    . 'Apply on the Settings page tries again'),
                implode(', ', $unremoved)
            );
        }

        $lasted = array_intersect_key($maybePassing, array_flip($this->thoseThatLasted(array_keys($maybePassing))));
        $problems = array_merge($problems, array_values($lasted));
        if ($problems !== []) {
            $this->warn(sprintf(
                gettext('CARP-VIP DHCP lease keeper problem: %s. HA failover may not work until resolved. '
                    . 'See Interfaces: Virtual IPs DHCP: Status.'),
                implode(', ', $problems)
            ));
        }
    }

    /**
     * Those of the keepers (and the leftover rewrite) whose problem may pass by itself, but has
     * been there for ALERT_GRACE_SECS, each counted from the first time it was seen. One without
     * a problem is forgotten.
     *
     * @param list<string> $present
     * @return list<string>
     */
    private function thoseThatLasted(array $present): array
    {
        if ($present === []) {
            @unlink(self::PROBLEM_SINCE_FILE);
            return [];
        }
        $now = time();
        // A missing or damaged file, or the bare number of an older version: nothing is noted.
        $noted = json_decode((string)@file_get_contents(self::PROBLEM_SINCE_FILE), true);
        $since = [];
        foreach ($present as $who) {
            $at = is_array($noted) ? ($noted[$who] ?? null) : null;
            // In the future: the clock was set back.
            $since[$who] = is_int($at) && $at > 0 && $at <= $now ? $at : $now;
        }
        if ($since !== $noted) {
            // Renamed into place: another page load must not read a half-written note.
            $new = self::PROBLEM_SINCE_FILE . '.' . getmypid();
            if (@file_put_contents($new, json_encode($since)) !== false) {
                @rename($new, self::PROBLEM_SINCE_FILE);
            }
        }
        return array_keys(array_filter($since, fn(int $at): bool => $now - $at >= self::ALERT_GRACE_SECS));
    }

    /**
     * The keepers and the virtual IPs of the configuration, as KeeperHealth takes them.
     *
     * @return array{list<array{enabled: bool, carpVip: string}>, list<array<string, string>>}
     */
    private function configured(): array
    {
        $config = Config::getInstance()->object();
        $keepers = [];
        foreach ($config->OPNsense->CarpVipDhcp->keepers->keeper ?? [] as $keeper) {
            $keepers[] = ['enabled' => (string)$keeper->enabled === '1', 'carpVip' => (string)$keeper->carpVip];
        }
        $vips = [];
        foreach ($config->virtualip->vip ?? [] as $vip) {
            $vips[] = ['mode' => (string)$vip->mode, 'subnet' => (string)$vip->subnet, 'vhid' => (string)$vip->vhid];
        }
        return [$keepers, $vips];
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
        foreach (@file(KeeperFiles::KEEPER_CONF, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            // A line with no request (or an empty one) is skipped, as read_keeper_records
            // (keeperconf.py) and the rc.d reader do.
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
     * Judges what the CARP service-status hook judges (a stale heartbeat, MISMATCH, cfgerr,
     * demote_now), but for every keeper, not only one that fails over on loss. Besides that
     * the VLAN priority, a missing VIP, the source-MAC rewrite and a silent gateway.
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
        // Its role reads as a backup's, so nothing below would say it.
        if (strpos($heartbeat, ' novip=1') !== false) {
            return self::maybePassing(gettext('its CARP VIP is not on the interface'));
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
        if (!preg_match('/\bvmac=(unknown\b|(?:refused|failed|unavailable):\S+)/', $heartbeat, $m)) {
            return null;
        }
        $state = $m[1];
        [$category, $reason] = explode(':', $state, 2) + [1 => ''];
        if ($reason === 'teardown') {
            // The keeper leaves a marker too, and the marker's line names the node: say it
            // once. This line is for a marker that could not be written.
            return $unremovedReported ? null : self::maybePassing(
                gettext('source MAC rewrite could not be removed and may still be active')
            );
        }
        if (!$this->heartbeatIsMaster($heartbeat)) {
            return null;
        }
        // unknown: the role was read but the CARP groups on the interface were not, so the
        // keeper builds nothing and removes the rewrite after a few probes. unavailable: it could
        // not read the graph, and it keeps a rewrite that worked, so it may well be active.
        $text = in_array($category, ['unknown', 'unavailable'], true)
            ? gettext('source MAC rewrite on the master cannot be verified (%s)')
            : gettext('source MAC rewrite not active on the master (%s); an ISP that checks the MAC drops its traffic');
        return self::maybePassing(sprintf($text, $state));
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
        // A fault only on the master (see heartbeatIsMaster).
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
     * Whether the heartbeat says that the keeper is the CARP master. Lease and ARP faults are
     * judged only there: a passive backup sends no DHCP and no nudges and holds no lease of its
     * own, so those states are normal for it. An absent marker (an older keeper, or before the
     * first CARP probe) counts as not master.
     */
    private function heartbeatIsMaster(string $heartbeat): bool
    {
        return strpos($heartbeat, ' master=1') !== false;
    }

    /**
     * The keeper holds its lease, but the gateway, having answered before (arpok>0), has been
     * silent for several nudges (KeeperHealth::arpReplyStaleSecs): the return path is likely
     * blackholed, which nothing else on the dashboard shows. arpok==0 (never seen) is ignored:
     * freshly acquired, or a NIC that drops the unicast reply, so it would cry wolf.
     *
     * Only the master nudges, so on a backup arpok freezes at its last reply as master; that
     * is not a fault.
     */
    private function arpReachabilityReason(string $heartbeat, int $nudgeInterval): ?string
    {
        if (!$this->heartbeatIsMaster($heartbeat)) {
            return null;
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
