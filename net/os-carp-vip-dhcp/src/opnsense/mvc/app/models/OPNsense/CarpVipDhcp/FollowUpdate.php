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
 * Makes this node follow a new lease (follow_update.php): the configuration, the CARP VIP,
 * the routing, keeper.conf, the keeper, the tunnels and the firewall alias. The keeper is not touched
 * before all it needs is in place. Every step can be repeated, so a retry repairs a follow
 * that stopped half-way. What changes in the configuration is FollowedAddress and
 * WanGateway; this class is the calls to the system. tests/php/test_follow_update.php pins
 * the calls and their order.
 */
final class FollowUpdate
{
    private const SERVICE = '/usr/local/etc/rc.d/carpvipdhcp';
    private const LOCK_FILE = '/var/run/carpvipdhcp-follow_update.lock';
    private const CONFIG_FILE = '/conf/config.xml';
    private const LOCK_ATTEMPTS = 60;
    private const RENDER_ATTEMPTS = 10;
    private const START_RETRIES = 24;
    private const START_RETRY_DELAY = 5;
    private const TABLE_ATTEMPTS = 10;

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
        // 'e': close on exec, so a program that is started here does not hold the lock after us.
        $lock = @fopen(self::LOCK_FILE, 'ce');
        if ($lock === false) {
            ScriptLog::report(
                LOG_ERR,
                'the lock file ' . self::LOCK_FILE . ' could not be opened; nothing is changed'
            );
            return 1;
        }
        if (!$this->takeLock($lock)) {
            ScriptLog::report(LOG_WARNING, 'another follow_update is still running; skipping');
            return 0;
        }

        $this->lockConfiguration();
        $done = $this->changeConfiguration();
        Config::getInstance()->unlock();   // also when nothing was saved: the alias sync waits for it
        if ($done !== null) {
            return $done;
        }
        // Stop BEFORE restarting the keeper when the VIP is not in place, so we never
        // DHCP-maintain an address CARP is not advertising.
        if (!$this->assignVip()) {
            return 1;
        }
        $this->removeOldAddress();
        $this->applyRouting();
        if (!$this->renderKeeperConf()) {
            return 1;
        }

        $started = $this->replaceKeeper();
        // The VIP has moved, so a keeper that did not start does not stop the rest.
        $this->setUpTunnels();
        $this->syncAliases();
        // All that saves or uses our copy of the configuration is done: another run that waits
        // would lose what it saves to the alias sync, or its tunnels to ours. The rest can be
        // repeated, so two runs may do it at once.
        $this->releaseLock();
        $this->reloadFilter();
        $this->waitForAliasTables();
        $this->dropOldConnections();
        // Nothing else starts the keeper, and nothing renews the lease until it runs.
        // Before the hooks: one of them may hang.
        for ($i = 0; !$started && $i < self::START_RETRIES; $i++) {
            sleep(self::START_RETRY_DELAY);
            $started = $this->startKeeper();
        }
        $this->runAddressHooks();

        echo $this->summary() . "\n";
        return $started ? 0 : 1;
    }

    /**
     * Single-writer per node. Two runs racing on the same node (a second keeper event, or a
     * retry overlapping the original) would both save the configuration and assign the VIPs,
     * and clobber each other. Another run may be for another keeper that got a new address at
     * the same time, so this one waits for it. One that takes longer than that is left alone:
     * the keeper asks again (FOLLOW_RETRY_DEADLINE). The lock is released at the exit too.
     *
     * @param resource $lock the open lock file
     */
    private function takeLock($lock): bool
    {
        for ($i = 0; !flock($lock, LOCK_EX | LOCK_NB); $i++) {
            if ($i === self::LOCK_ATTEMPTS) {
                return false;
            }
            sleep(1);
        }
        $this->lock = $lock;
        return true;
    }

    /**
     * Lock OPNsense's configuration and read it again: it was read when the script started, and
     * saving that would undo what the GUI, or a run we waited for, has saved.
     */
    private function lockConfiguration(): void
    {
        global $config;
        Config::getInstance()->lock();
        $config = parse_config();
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

        // A retry (or the peer) may already have moved the VIP: then it is found by the new
        // address, so its prefix and the gateway still follow.
        $vipIp = FollowedAddress::vipInterface($config, $oldIp) === null ? $newIp : $oldIp;
        $this->vipInterface = (string)FollowedAddress::vipInterface($config, $vipIp);
        list($vipChanged, $this->prefixChanged) =
            FollowedAddress::moveVip($config, $vipIp, $newIp, $this->request->newBits);
        $keeperChanged = FollowedAddress::moveKeepers($config, $oldIp, $newIp);

        // A network-only update whose gateway is not there has nothing else to do, and
        // restarting the keeper would only bring one that sees the same mismatch and asks
        // again: stop here.
        if (!$this->repointGateway() && !$this->request->movesAddress() && !$this->prefixChanged) {
            return 1;
        }

        if ($vipChanged || $keeperChanged || $this->gatewayChanged) {
            // Only a keeper change without a VIP change means a missing VIP (a gateway-only
            // change on an already-moved VIP is fine). The template drops a keeper without a
            // matching VIP, so lease-keeping stops: say so.
            if ($keeperChanged && !$vipChanged) {
                ScriptLog::report(
                    LOG_WARNING,
                    "warning: keeper referenced {$oldIp} but no CARP VIP has that subnet"
                );
            }
            // The VIP is assigned from the file: moved without it, the old address would be gone
            // and the new one never set.
            if (!$this->saveConfiguration("carpvipdhcp: follow ISP address {$oldIp} -> {$newIp}")) {
                ScriptLog::report(LOG_ERR, 'the change was not saved; nothing is moved');
                return 1;
            }
            return null;
        }

        // Nothing referenced the old address. If a CARP VIP already carries the new one, a
        // previous run (or the peer node) moved the configuration and this is a retry: apply
        // the derived state (VIP, keeper.conf, alias, hooks) again, to repair a follow that
        // stopped half-way.
        if (FollowedAddress::vipInterface($config, $newIp) === null) {
            ScriptLog::report(LOG_WARNING, "no CARP VIP or keeper with address {$oldIp}");
            return 0;
        }
        ScriptLog::report(LOG_NOTICE, "already at {$newIp}; re-applying derived state (idempotent retry)");
        return null;
    }

    /**
     * Save, and see that the file has it. Core opens a file it may not write for reading, and does
     * not look at what the write returned, so it says that all is well then, and on a full disk.
     * Any other time than the one we read will do: a save by the GUI right after ours has ours in it.
     */
    private function saveConfiguration(string $description): bool
    {
        global $config;
        $timeRead = (string)($config['revision']['time'] ?? '');
        if (!is_array(write_config($description))) {
            return false;
        }
        $handle = @fopen(self::CONFIG_FILE, 'r');
        if ($handle === false || !flock($handle, LOCK_SH)) {   // a save empties the file first
            return false;
        }
        $file = @simplexml_load_string((string)stream_get_contents($handle));
        return $file !== false && (string)$file->revision->time !== $timeRead;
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
     * Set the routes again. Needed also when the gateway is the same: a route belongs to an
     * address of the interface, and the kernel removes it with the old one. Where the VIP is the
     * only address in the gateway's subnet, that is the default route.
     * Core's function ends with the monitor hook, so dpinger does not keep probing the OLD
     * gateway and flag it down. For this interface and IPv4 only, as in rc.newwanip: another
     * WAN and its monitor are left alone.
     */
    private function applyRouting(): void
    {
        if ($this->vipInterface === '') {
            return;
        }
        require_once("system.inc");
        system_routing_configure(false, [$this->vipInterface], true, 'inet');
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
            $conf = (string)@file_get_contents(KeeperFiles::KEEPER_CONF);   // missing file -> ''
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
        $oldId = escapeshellarg(KeeperFiles::keeperId($this->request->oldIp));
        // A failed stop is not fatal: the new keeper must start either way, or nothing renews
        // the lease.
        $this->succeeds(self::SERVICE . " stop $oldId", LOG_WARNING, 'keeper stop');
        return $this->startKeeper();
    }

    private function startKeeper(): bool
    {
        $newId = escapeshellarg(KeeperFiles::keeperId($this->request->newIp));
        return $this->succeeds(self::SERVICE . " start $newId", LOG_ERR, 'keeper start');
    }

    /**
     * Set up the tunnels (GRE, GIF) from this interface again, with core's functions, as
     * rc.newwanip does: a tunnel keeps the local address it was made with, and sends nothing
     * once that is gone. The far end has to be told the new address by other means. Core also
     * sets a route to the far end of a GIF, over a static one, so the routes are set once more.
     */
    private function setUpTunnels(): void
    {
        if (!$this->request->movesAddress() || $this->vipInterface === '') {
            return;
        }
        $devices = array_merge(
            link_interface_to_gre($this->vipInterface, true, 4),
            link_interface_to_gif($this->vipInterface, true, 4)
        );
        if ($devices !== []) {
            require_once("plugins.inc");
            interfaces_restart_by_device(false, $devices);
            $this->applyRouting();
        }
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
     * Load the firewall rules again: a rule with reply-to or route-to has the gateway's address
     * in it. The alias sync reloads them only when an alias changed. Not fatal: pf keeps the
     * rules it has.
     */
    private function reloadFilter(): void
    {
        // configctl ends with 0 also when the action failed; the answer tells.
        exec('/usr/local/sbin/configctl filter reload 2>&1', $output);
        $answer = implode(' | ', array_filter($output));
        if ($answer !== 'OK') {
            ScriptLog::report(LOG_ERR, "filter reload failed: {$answer}");
        }
    }

    /**
     * Wait until the table of the synced alias has lost the old address. OPNsense fills it in the
     * background after the reload, and a connection that is dropped before that comes back with
     * the old address. It is asked again each time: it skips a refresh while another one runs.
     */
    private function waitForAliasTables(): void
    {
        global $config;
        if (!$this->request->movesAddress()) {
            return;
        }
        $old = escapeshellarg($this->request->oldIp);
        foreach (FollowedAddress::aliasNames($config, $this->request->newIp) as $name) {
            $hasOld = '/sbin/pfctl -t ' . escapeshellarg($name) . " -T test $old 2>&1";
            for ($i = 0; $i <= self::TABLE_ATTEMPTS; $i++) {
                exec($hasOld, $output, $status);
                if ($status !== 0) {
                    break;
                }
                if ($i === self::TABLE_ATTEMPTS) {
                    ScriptLog::report(
                        LOG_WARNING,
                        "the alias {$name} still has {$this->request->oldIp}; "
                            . 'a connection that is open now may keep the old address'
                    );
                    break;
                }
                exec('/usr/local/sbin/configctl filter refresh_aliases 2>&1');
                sleep(1);
            }
        }
    }

    /**
     * Drop the connections that use the old address or the old gateway, as rc.newwanip does. pf
     * holds on to both for as long as a connection has traffic, so a client that never stops
     * sending would never get an answer again. Best effort.
     */
    private function dropOldConnections(): void
    {
        if ($this->request->movesAddress()) {
            $address = escapeshellarg($this->request->oldIp);
            exec("/sbin/pfctl -k 0.0.0.0/0 -k $address 2>&1");
            exec("/sbin/pfctl -k $address 2>&1");
        }
        if ($this->gatewayMoved) {
            exec('/sbin/pfctl -k gateway -k ' . escapeshellarg((string)$this->request->oldGateway) . ' 2>&1');
        }
    }

    /**
     * Parity with a native address change: the newwanip hooks for the VIP's interface, now
     * that the VIP, routing, keepers and alias all agree. Dynamic DNS and WireGuard learn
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
        openlog('carpvipdhcp', LOG_ODELAY, LOG_USER);   // a hook (Unbound's) may have opened it under its own name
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
