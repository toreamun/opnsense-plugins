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
 * Makes this node follow a new lease (follow_update.php): the configuration, the CARP VIP,
 * the routing, keeper.conf, the keeper and the firewall alias. The keeper is not touched
 * before all it needs is in place. Every step can be repeated, so a retry repairs a follow
 * that stopped half-way. What changes in the configuration is FollowedAddress and
 * WanGateway; this class is the calls to the system. tests/php/test_follow_update.php pins
 * the calls and their order.
 */
final class FollowUpdate
{
    private const LOCK_FILE = '/var/run/carpvipdhcp-follow_update.lock';
    private const KEEPER_CONF = '/usr/local/etc/carpvipdhcp/keeper.conf';
    private const RENDER_ATTEMPTS = 10;

    /** @var resource|null the open lock file while the lock is held */
    private $lock = null;
    /** The interface key of the VIP, '' when there is none. */
    private string $vipInterface = '';
    private bool $prefixChanged = false;
    private bool $gatewayChanged = false;
    /** The gateway has the new address, from this run or an earlier one. */
    private bool $gatewayMoved = false;

    public function __construct(private readonly FollowRequest $request)
    {
    }

    /** Follow, and return the exit code of the script. */
    public function run(): int
    {
        if (!$this->takeLock()) {
            ScriptLog::report(LOG_WARNING, 'another follow_update is already running; skipping');
            return 0;
        }

        $done = $this->changeConfiguration();
        if ($done !== null) {
            return $done;
        }
        // Stop BEFORE restarting the keeper when the VIP is not in place, so we never
        // DHCP-maintain an address CARP is not advertising.
        if (!$this->assignVip()) {
            return 1;
        }
        $this->removeOldAddress();
        if ($this->gatewayMoved) {
            $this->applyRouting();
        }
        if (!$this->renderKeeperConf()) {
            return 1;
        }

        // BEFORE starting the keeper: PHP file descriptors are not close-on-exec, so it would
        // inherit the lock and hold it for its whole lifetime -- silently skipping every
        // later follow on this node. What the lock protects (config write, reconfigure,
        // template render) is complete here; the rest can be repeated, so a racing late
        // runner converges harmlessly.
        $this->releaseLock();
        $started = $this->replaceKeeper();
        // The VIP has moved, so a keeper that did not start does not stop the rest.
        $this->syncAliases();
        $this->runAddressHooks();

        echo $this->summary() . "\n";
        return $started ? 0 : 1;
    }

    /**
     * Single-writer per node. Two runs racing on the same node (a second keeper event, or a
     * retry overlapping the original) would both save the configuration and assign the VIPs,
     * and clobber each other. When another run holds the lock, that run converges to the same
     * address (both nodes share the chaddr, so the ISP hands out one lease), so this one can
     * bow out. The lock is released at the exit too.
     */
    private function takeLock(): bool
    {
        $lock = fopen(self::LOCK_FILE, 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return false;
        }
        $this->lock = $lock;
        return true;
    }

    private function releaseLock(): void
    {
        flock($this->lock, LOCK_UN);
        fclose($this->lock);
        $this->lock = null;
    }

    /**
     * Move the CARP VIP, the keepers and the WAN gateway in the configuration, and save it.
     *
     * @return int|null the exit code when there is nothing more to do, else null
     */
    private function changeConfiguration(): ?int
    {
        global $config;
        $oldIp = $this->request->oldIp;
        $newIp = $this->request->newIp;

        if (!FollowedAddress::isKeepers($config, $oldIp, $newIp)) {
            ScriptLog::report(LOG_WARNING, "no keeper with address {$oldIp}; nothing is changed");
            return 0;
        }

        // The interface is read first; a retry (or the peer) may already have moved the VIP:
        // then it is found by the new address, so the gateway is still repointed.
        $this->vipInterface = FollowedAddress::vipInterface($config, $oldIp)
            ?: (string)FollowedAddress::vipInterface($config, $newIp);
        list($vipChanged, $this->prefixChanged) =
            FollowedAddress::moveVip($config, $oldIp, $newIp, $this->request->newBits);
        $keeperChanged = FollowedAddress::moveKeepers($config, $oldIp, $newIp);

        // A network-only update whose gateway is not there has nothing else to do, and
        // restarting the keeper would only bring one that sees the same mismatch and asks
        // again: stop here.
        if (!$this->repointGateway() && !$this->request->movesAddress() && !$this->prefixChanged) {
            return 1;
        }

        if ($vipChanged || $keeperChanged || $this->gatewayChanged) {
            // Only a keeper change without a VIP change means a missing VIP (a gateway-only
            // change on an already-moved VIP is fine). keeper.conf is rendered by resolving
            // the keeper's carpVip against a matching VIP, so without one the keeper is
            // dropped from the render (lease-keeping stops). Surface it rather than silently
            // restart into an empty table.
            if ($keeperChanged && !$vipChanged) {
                ScriptLog::report(
                    LOG_WARNING,
                    "warning: keeper referenced {$oldIp} but no CARP VIP has that subnet"
                );
            }
            write_config("carpvipdhcp: follow ISP address {$oldIp} -> {$newIp}");
            return null;
        }

        // Nothing referenced the old address. Either there is genuinely nothing to do, or a
        // previous run (or the peer node) already moved the configuration and this is a
        // retry. If a CARP VIP already carries the new address, apply the derived state again
        // (VIP assignment, keeper.conf, alias, and the hooks a crashed original may have died
        // before), so that a half-finished follow is repaired.
        if (FollowedAddress::vipInterface($config, $newIp) === null) {
            ScriptLog::report(LOG_WARNING, "no CARP VIP or keeper with address {$oldIp}");
            return 0;
        }
        ScriptLog::report(LOG_NOTICE, "already at {$newIp}; re-applying derived state (idempotent retry)");
        return null;
    }

    /**
     * Repoint the WAN gateway on the VIP's interface (the enabled IPv4 entry on the old
     * address) to the new one, with its monitor. A gateway already on the new address (a
     * retry, or HA sync got there first) still needs its routing applied.
     *
     * @return bool false when the gateway to repoint is not there
     */
    private function repointGateway(): bool
    {
        global $config;
        $oldGateway = $this->request->oldGateway;
        $newGateway = $this->request->newGateway;
        if ($oldGateway === null || $newGateway === null || $this->vipInterface === '') {
            return true;
        }
        list($this->gatewayChanged, $alreadyMoved) =
            WanGateway::repoint($config, $this->vipInterface, $oldGateway, $newGateway);
        $this->gatewayMoved = $this->gatewayChanged || $alreadyMoved;
        if (!$this->gatewayMoved) {
            ScriptLog::report(
                LOG_WARNING,
                "warning: no enabled IPv4 gateway on {$this->vipInterface} with address {$oldGateway} to repoint"
            );
        }
        return $this->gatewayMoved;
    }

    /** Assign the VIPs of the configuration to their interfaces. */
    private function assignVip(): bool
    {
        return $this->succeeds(
            '/usr/local/opnsense/scripts/interfaces/reconfigure_vips.php',
            LOG_ERR,
            'reconfigure_vips'
        );
    }

    /**
     * assignVip ADDS the new CARP VIP but leaves the old address on the interface as a runtime
     * alias, so repeated follows would accumulate stale VIPs (harmless -- nothing leases the
     * old address -- but untidy). Best effort, never fatal (a reboot would clear it anyway).
     */
    private function removeOldAddress(): void
    {
        if (!$this->request->movesAddress() || $this->vipInterface === '') {
            return;
        }
        $device = get_real_interface($this->vipInterface);
        if (!empty($device)) {
            exec('/sbin/ifconfig ' . escapeshellarg($device) . ' -alias '
                . escapeshellarg($this->request->oldIp) . ' 2>&1');
        }
    }

    /**
     * Install the default route of the moved gateway (assigning the VIP does not touch it),
     * and retarget its monitor, or dpinger keeps probing the OLD gateway and flags it down
     * (core's post-address-change sequence fires monitor alongside newwanip when the gateway
     * changes).
     */
    private function applyRouting(): void
    {
        require_once("system.inc");
        if (function_exists('system_routing_configure')) {
            system_routing_configure();
        } else {
            exec('/usr/local/sbin/configctl interface routes configure 2>&1');
        }
        require_once("plugins.inc");
        plugins_configure('monitor');
    }

    /**
     * Re-render keeper.conf, and WAIT until it has the new address (and the new prefix).
     * configd caches config.xml, so right after the save the template can still render the OLD
     * values (sub-second mtime race). Restarting on a stale render would rebind the daemon to
     * the old address, or let it see the old prefix again, so the follow fires again and the
     * restart loops.
     */
    private function renderKeeperConf(): bool
    {
        $freshFields = ["request={$this->request->newIp}"];
        if ($this->request->newBits !== null) {
            $freshFields[] = "vipbits={$this->request->newBits}";
        }
        // A stale render still names the old gateway (a fresh one names the new gateway, or
        // none when the interface has several).
        $staleFields = $this->gatewayMoved ? ["wangw={$this->request->oldGateway}"] : [];

        for ($i = 0; $i < self::RENDER_ATTEMPTS; $i++) {
            exec('/usr/local/sbin/configctl template reload OPNsense/CarpVipDhcp 2>&1');
            $conf = (string)@file_get_contents(self::KEEPER_CONF);   // missing file -> ''
            if (FollowedAddress::isRendered($conf, $freshFields, $staleFields)) {
                return true;
            }
            sleep(1);
        }
        ScriptLog::report(
            LOG_ERR,
            'keeper.conf never reflected ' . implode(' ', $freshFields) . ' after reload; not restarting'
        );
        return false;
    }

    /**
     * Restart only the keeper that changed address, not every keeper on the node. The daemon
     * is keyed by an id made from its request IP, so a follow renames it. The old one must be
     * stopped and the new one started SEPARATELY: `restart <old id>` would stop the old daemon
     * but then skip the renamed line in keeper.conf -> 0 keepers started -> nothing renews the
     * lease -> the WAN silently blackholes at the next expiry. KeeperFiles::keeperId is the
     * mapping the rc script's carpvipdhcp_keeper_id makes too (tests/test_keeper_files.py).
     *
     * @return bool whether the new keeper started
     */
    private function replaceKeeper(): bool
    {
        $service = '/usr/local/etc/rc.d/carpvipdhcp';
        $oldId = escapeshellarg(KeeperFiles::keeperId($this->request->oldIp));
        $newId = escapeshellarg(KeeperFiles::keeperId($this->request->newIp));
        // A failed stop is not fatal: the new keeper must start either way, or nothing renews
        // the lease.
        $this->succeeds("$service stop $oldId", LOG_WARNING, 'keeper stop');
        return $this->succeeds("$service start $newId", LOG_ERR, 'keeper start');
    }

    /**
     * Mirror the new address into any firewall Host alias the keepers manage, in a separate
     * php process, which reads the configuration just saved. Not fatal: the address has
     * followed and CARP is advertising it; only the alias lags. Surfaced so `sync_aliases`
     * can be re-run.
     */
    private function syncAliases(): void
    {
        $this->succeeds(
            '/usr/local/opnsense/scripts/OPNsense/CarpVipDhcp/manage_alias.php',
            LOG_WARNING,
            'manage_alias'
        );
    }

    /**
     * Parity with a native address change: the newwanip hooks for the VIP's interface, now
     * that the VIP, routing, keepers and alias all agree. Dynamic DNS and VPN endpoints learn
     * the new address from them. Only when the address changed: a prefix or gateway update
     * leaves those as they are.
     *
     * "newwanip" is a historical name: the chain is per-interface and the consumers
     * self-select on the interface argument, so firing it is correct wherever the VIP lives
     * (native DHCP on a non-WAN interface fires the same chain). Deliberately NOT
     * rc.newwanip: on a dhcp-configured interface that would re-run interface_configure and
     * disturb the native lease; the hook chain is the part the consumers need.
     */
    private function runAddressHooks(): void
    {
        if (!$this->request->movesAddress() || $this->vipInterface === '') {
            return;
        }
        // Said BEFORE the hooks: a hook that hangs or gets the action killed must not hide
        // that the chain was reached. The stable 'carpvipdhcp' ident is a greppable contract
        // (a regression suite asserts the line); log_msg would ident differently.
        openlog('carpvipdhcp', LOG_ODELAY, LOG_USER);
        syslog(LOG_NOTICE, "running newwanip hooks for {$this->vipInterface} after follow "
            . "{$this->request->oldIp} -> {$this->request->newIp}");
        require_once("plugins.inc");
        plugins_configure('newwanip', false, [[$this->vipInterface], 'inet']);
        syslog(LOG_NOTICE, "newwanip hooks for {$this->vipInterface} completed");
    }

    private function summary(): string
    {
        $summary = "updated CARP VIP {$this->request->oldIp} -> {$this->request->newIp}";
        if ($this->prefixChanged) {
            $summary .= " (prefix /{$this->request->newBits})";
        }
        if ($this->gatewayChanged) {
            $summary .= " and WAN gateway {$this->request->oldGateway} -> {$this->request->newGateway}";
        }
        return $summary;
    }

    /** Run a command; when it fails, report its status and what it printed at this level. */
    private function succeeds(string $command, int $level, string $name): bool
    {
        $output = [];
        $status = 0;
        exec("$command 2>&1", $output, $status);
        if ($status !== 0) {
            ScriptLog::report($level, "{$name} failed (rc={$status}): " . implode(' | ', $output));
        }
        return $status === 0;
    }
}
