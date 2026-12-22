#!/usr/local/bin/php
<?php

/*
 * follow_update.php <old_ip> <new_ip> [<old_gw> <new_gw> <new_bits>]
 *
 * Triggered by a follow-mode keeper daemon when the ISP hands out a different
 * address, or the same address with a different subnet mask or router. Rewrites
 * the CARP VIP (whose current subnet is <old_ip>) and every keeper that
 * references it to <new_ip>, then re-applies the VIP and restarts the keepers.
 * Both HA nodes run this independently and converge on the same address because
 * they share the same chaddr (one ISP lease per chaddr).
 *
 * The daemon also passes the old/new gateway when the lease's router differs
 * from the configured gateway (or, with no single configured gateway, from the
 * previous lease's router, on an address follow only), and the new prefix length when the lease's subnet
 * mask differs from the VIP's prefix: the WAN gateway and the VIP's subnet_bits
 * are updated too and routing is reapplied, so outbound keeps working (parity
 * with a plain DHCP interface). "-" (or an empty string) marks a part that does
 * not change; old_ip == new_ip with a new prefix or gateway is a network-only
 * update. Without those args only the address moves.
 *
 * After an address move (not a prefix- or gateway-only update) the newwanip hooks run for the VIP's
 * interface (dynamic DNS, VPN endpoints, ...), completing the parity: those
 * consumers learn about the new address just as they would after a native
 * lease change. "newwanip" is a historical name: the chain is per-interface
 * and the consumers self-select on the interface argument, so firing it is
 * correct wherever the VIP lives (native DHCP on a non-WAN interface fires
 * the same chain). Deliberately NOT rc.newwanip: on a dhcp-configured
 * interface that would re-run interface_configure and disturb the native
 * lease; the hook chain is the part the consumers need.
 */

require_once("config.inc");
require_once("util.inc");
require_once("interfaces.inc");

if ($argc < 3) {
    fwrite(STDERR, "usage: follow_update.php <old_ip> <new_ip>\n");
    exit(1);
}
$old_ip = $argv[1];
$new_ip = $argv[2];

foreach ([$old_ip, $new_ip] as $ip) {
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        fwrite(STDERR, "invalid IPv4 argument: {$ip}\n");
        exit(1);
    }
}
// Optional network args: the gateway to repoint (old_gw + new_gw together) and
// the VIP's new prefix length. The configd action always passes 5 params and
// pads a shorter call with empty strings; the daemon sends "-" for a part that
// does not change (configctl drops an empty argument). Both mean "unchanged".
$optional_arg = function ($i) use ($argc, $argv) {
    return ($argc > $i && $argv[$i] !== '' && $argv[$i] !== '-') ? $argv[$i] : null;
};
$old_gw = $optional_arg(3);
$new_gw = $optional_arg(4);
if ($old_gw !== null || $new_gw !== null) {
    foreach ([$old_gw, $new_gw] as $g) {
        if ($g === null || !filter_var($g, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            fwrite(STDERR, "invalid gateway argument: " . ($g ?? '(missing)') . "\n");
            exit(1);
        }
    }
}
$bits_arg = $optional_arg(5);
$new_bits = null;
if ($bits_arg !== null) {
    $new_bits = (int)$bits_arg;
    if ((string)$new_bits !== $bits_arg || $new_bits < 1 || $new_bits > 32) {
        fwrite(STDERR, "invalid prefix bits: {$bits_arg}\n");
        exit(1);
    }
}
if ($old_ip === $new_ip && $new_gw === null && $new_bits === null) {
    exit(0);
}

// Single-writer per node. Two follow_update runs racing on the same node (a
// second keeper event, or a retry overlapping the original) would both call
// write_config + reconfigure_vips and clobber each other. Take a non-blocking
// exclusive lock; if another run already holds it, that run converges to the
// same address (both nodes share the chaddr, so the ISP hands out one lease),
// so this one can simply bow out. The lock releases automatically on exit.
$lockfh = fopen('/var/run/carpvipdhcp-follow_update.lock', 'c');
if ($lockfh === false || !flock($lockfh, LOCK_EX | LOCK_NB)) {
    fwrite(STDERR, "another follow_update is already running; skipping\n");
    exit(0);
}

global $config;
$vip_changed = false;
$keeper_changed = false;
$vip_interface = '';

// A single VIP deserializes as one associative array, not a list of one
// (the same quirk the keeper section below handles). Normalize to a list so
// the loops here and the already-migrated re-check see actual VIP entries;
// write_config serializes a one-element list back to identical XML.
if (isset($config['virtualip']['vip']['mode'])) {
    $config['virtualip']['vip'] = [$config['virtualip']['vip']];
}
$bits_changed = false;

// 1. Rewrite the CARP VIP whose current subnet is old_ip.
if (isset($config['virtualip']['vip']) && is_array($config['virtualip']['vip'])) {
    foreach ($config['virtualip']['vip'] as $idx => $vip) {
        if (($vip['mode'] ?? '') === 'carp' && ($vip['subnet'] ?? '') === $old_ip) {
            $vip_interface = $vip['interface'] ?? '';
            // Mark a change only when there is one: a gateway-only update must not
            // re-add the CARP address (a prefix change does, and costs a CARP failover).
            if ($old_ip !== $new_ip) {
                $config['virtualip']['vip'][$idx]['subnet'] = $new_ip;
                $vip_changed = true;
            }
            if ($new_bits !== null && (string)($vip['subnet_bits'] ?? '') !== (string)$new_bits) {
                $config['virtualip']['vip'][$idx]['subnet_bits'] = $new_bits;
                $vip_changed = true;
                $bits_changed = true;
            }
        }
    }
}
// A retry (or the peer) may already have moved the VIP: find its interface by the
// new address, so the gateway below is still repointed.
if ($vip_interface === '') {
    foreach ($config['virtualip']['vip'] ?? [] as $vip) {
        if (($vip['mode'] ?? '') === 'carp' && ($vip['subnet'] ?? '') === $new_ip) {
            $vip_interface = $vip['interface'] ?? '';
            break;
        }
    }
}

// 2. Update every keeper that referenced the old address. Use direct assignment
// (not a &reference to the subtree) so write_config serializes the change.
if (isset($config['OPNsense']['CarpVipDhcp']['keepers']['keeper'])) {
    // Same single-entry quirk as the VIPs above; normalize to a list once.
    $keepers = $config['OPNsense']['CarpVipDhcp']['keepers']['keeper'];
    if (isset($keepers['carpVip']) || isset($keepers['@attributes'])) {
        $config['OPNsense']['CarpVipDhcp']['keepers']['keeper'] = [$keepers];
    }
    foreach ($config['OPNsense']['CarpVipDhcp']['keepers']['keeper'] as $k => $entry) {
        if ($old_ip !== $new_ip && ($entry['carpVip'] ?? '') === $old_ip) {
            $config['OPNsense']['CarpVipDhcp']['keepers']['keeper'][$k]['carpVip'] = $new_ip;
            $keeper_changed = true;
        }
    }
}

// 2b. Repoint the WAN gateway on the VIP's interface (the enabled IPv4 entry whose
// current gateway is old_gw) to the new gateway. Current OPNsense keeps the
// gateways in its Gateways model (OPNsense/Gateways/gateway_item); an older
// configuration keeps them in the legacy gateways/gateway_item list. Look in both.
// A single entry deserializes as one associative array (the same quirk as the
// VIPs and keepers above), so normalize each to a list first.
// An explicit monitor address equal to the old gateway moves with it, or dpinger
// keeps probing the dead address and marks the gateway down. A gateway already on
// new_gw (a retry, or HA sync got there first) still needs routing reapplied below.
$gw_entry_changed = false;
$gw_already_moved = false;
$repoint = function (array &$items) use ($vip_interface, $old_gw, $new_gw, &$gw_entry_changed, &$gw_already_moved) {
    if (isset($items['@attributes']) || isset($items['gateway']) || isset($items['interface'])) {
        $items = [$items];
    }
    foreach ($items as $gidx => $gw) {
        if (
            !is_array($gw) || ($gw['interface'] ?? '') !== $vip_interface
            || ($gw['ipprotocol'] ?? 'inet') !== 'inet' || ($gw['disabled'] ?? '0') === '1'
        ) {
            continue;
        }
        if (($gw['gateway'] ?? '') === $old_gw) {
            $items[$gidx]['gateway'] = $new_gw;
            if (($gw['monitor'] ?? '') === $old_gw) {
                $items[$gidx]['monitor'] = $new_gw;
            }
            $gw_entry_changed = true;
        } elseif (($gw['gateway'] ?? '') === $new_gw) {
            $gw_already_moved = true;
            // The gateway may have been corrected by hand without its monitor.
            if (($gw['monitor'] ?? '') === $old_gw) {
                $items[$gidx]['monitor'] = $new_gw;
                $gw_entry_changed = true;
            }
        }
    }
};
if ($new_gw !== null && $vip_interface !== '') {
    if (isset($config['OPNsense']['Gateways']['gateway_item'])
            && is_array($config['OPNsense']['Gateways']['gateway_item'])) {
        $repoint($config['OPNsense']['Gateways']['gateway_item']);
    }
    if (isset($config['gateways']['gateway_item']) && is_array($config['gateways']['gateway_item'])) {
        $repoint($config['gateways']['gateway_item']);
    }
    if (!$gw_entry_changed && !$gw_already_moved) {
        fwrite(STDERR, "warning: no enabled IPv4 gateway on {$vip_interface} with address {$old_gw} to repoint\n");
        // A network-only update (same address, no new prefix) has nothing else to do,
        // and restarting the keepers would only bring one that sees the same mismatch
        // and asks again: stop here.
        if ($old_ip === $new_ip && !$bits_changed) {
            exit(1);
        }
    }
}

if (!$vip_changed && !$keeper_changed && !$gw_entry_changed) {
    // Nothing referenced old_ip. Either there is genuinely nothing to do, or a
    // previous run (or the peer node) already migrated the config to new_ip and
    // this is a retry. If a CARP VIP already carries new_ip, fall through and
    // re-apply the derived state (VIP assignment, keeper.conf, alias) so a
    // half-finished migration is repaired idempotently; otherwise nothing to do.
    $already_migrated = false;
    foreach ($config['virtualip']['vip'] ?? [] as $vip) {
        if (($vip['mode'] ?? '') === 'carp' && ($vip['subnet'] ?? '') === $new_ip) {
            $already_migrated = true;
            // The retry must also run the notification tail below (a crashed
            // original may have died before it), so learn the interface here.
            $vip_interface = $vip['interface'] ?? '';
            break;
        }
    }
    if (!$already_migrated) {
        fwrite(STDERR, "no CARP VIP or keeper with address {$old_ip}\n");
        exit(0);
    }
    fwrite(STDERR, "already at {$new_ip}; re-applying derived state (idempotent retry)\n");
} else {
    // Only a keeper change without a VIP change means a missing VIP (a gateway-only
    // change on an already-moved VIP is fine).
    if ($keeper_changed && !$vip_changed) {
        // A keeper referenced old_ip but no CARP VIP has that subnet. keeper.conf is
        // rendered by resolving the keeper's carpVip against a matching VIP, so
        // without a VIP the keeper is dropped from the render (lease-keeping stops).
        // Surface it rather than silently restart into an empty table.
        fwrite(STDERR, "warning: keeper referenced {$old_ip} but no CARP VIP has that subnet\n");
    }

    write_config("carpvipdhcp: follow ISP address {$old_ip} -> {$new_ip}");
}

// Re-assign the VIP address on the interface. Abort BEFORE restarting keepers if
// this fails, so we never DHCP-maintain an address CARP is not advertising.
$out = array();
$rc = 0;
exec('/usr/local/opnsense/scripts/interfaces/reconfigure_vips.php 2>&1', $out, $rc);
if ($rc !== 0) {
    fwrite(STDERR, "reconfigure_vips failed (rc={$rc}): " . implode(' | ', $out) . "\n");
    exit(1);
}

// reconfigure_vips ADDS the new CARP VIP but leaves the old address on the
// interface as a runtime alias, so repeated follows would accumulate stale VIPs
// (harmless -- nothing leases the old address -- but untidy). Best-effort remove
// it; never fatal (a reboot would clear it anyway).
if ($vip_interface !== '' && $old_ip !== $new_ip) {
    $dev = get_real_interface($vip_interface);
    if (!empty($dev)) {
        exec('/sbin/ifconfig ' . escapeshellarg($dev) . ' -alias ' . escapeshellarg($old_ip) . ' 2>&1');
    }
}

// The WAN gateway moved, so reapply routing (reconfigure_vips
// re-adds the VIP but does not touch the default route). The config change above
// is what persists; this reapply installs the new default route. Also when the
// gateway was already moved (a retry, or HA sync): its routing may not be applied.
if ($gw_entry_changed || $gw_already_moved) {
    require_once("system.inc");
    if (function_exists('system_routing_configure')) {
        system_routing_configure();
    } else {
        exec('/usr/local/sbin/configctl interface routes configure 2>&1');
    }
    // The gateway moved: retarget its monitor too, or dpinger keeps probing
    // the OLD gateway and flags it down (core's post-address-change sequence
    // fires monitor alongside newwanip when the gateway changes).
    require_once("plugins.inc");
    plugins_configure('monitor');
}

// Re-render keeper.conf, then WAIT until it actually reflects new_ip (and the new
// prefix) before restarting. configd caches config.xml, so right after
// write_config the template can still render the OLD values (sub-second mtime
// race). Restarting on a stale render would rebind the daemon to old_ip, or let
// it see the old prefix again, so the follow fires again and the restart loops.
// Reload+verify (crossing the mtime second) before restarting.
$keeper_conf = '/usr/local/etc/carpvipdhcp/keeper.conf';
$fresh_fields = ["request={$new_ip}"];
if ($new_bits !== null) {
    $fresh_fields[] = "vipbits={$new_bits}";
}
// A moved gateway (now, or by an earlier run this one retries): a stale render
// still names the old one (a fresh one names the new gateway, or none when the
// interface has several).
$stale_fields = ($gw_entry_changed || $gw_already_moved) ? ["wangw={$old_gw}"] : [];
$rendered_ok = false;
for ($i = 0; $i < 10; $i++) {
    exec('/usr/local/sbin/configctl template reload OPNsense/CarpVipDhcp 2>&1');
    $conf = @file_get_contents($keeper_conf);
    if ($conf !== false) {
        foreach (explode("\n", $conf) as $line) {
            // keeper.conf is pipe-separated key=value fields in no fixed order;
            // match each field by name (exact, so 1.2.3.4 does not match 1.2.3.40).
            $fields = explode('|', $line);
            if (count(array_diff($fresh_fields, $fields)) === 0
                    && count(array_intersect($stale_fields, $fields)) === 0) {
                $rendered_ok = true;
                break 2;
            }
        }
    }
    sleep(1);
}
if (!$rendered_ok) {
    fwrite(STDERR, "keeper.conf never reflected " . implode(' ', $fresh_fields) . " after reload; not restarting\n");
    exit(1);
}

// Release the follow lock BEFORE starting daemons: PHP file descriptors are
// not close-on-exec, so a keeper started below would inherit the lock fd and
// hold the lock for its whole lifetime -- silently skipping every later
// follow on this node. The section the lock protects (config write,
// reconfigure, template render) is complete and consistent here; the restart
// tail below is idempotent, so a racing late runner converges harmlessly.
flock($lockfh, LOCK_UN);
fclose($lockfh);

// Replace only the keeper that just changed address, not every keeper on the
// node. The daemon is keyed by a filesystem-safe id derived from its request IP,
// so a follow renames it old_id -> new_id. We must stop old_id and start new_id
// SEPARATELY: `restart <old_id>` would stop the old daemon but then
// carpvipdhcp_start (honouring only_keeper_id=old_id) skips the renamed new_ip line in
// keeper.conf -> 0 keepers started -> nothing renews the lease -> the WAN
// silently blackholes at the next expiry. KeeperFiles::keeperId is the mapping the rc
// script's carpvipdhcp_keeper_id makes too (tests/test_keeper_files.py).
$old_id = \OPNsense\CarpVipDhcp\KeeperFiles::keeperId($old_ip);
$new_id = \OPNsense\CarpVipDhcp\KeeperFiles::keeperId($new_ip);
$stop_out = array();
$stop_rc = 0;
exec('/usr/local/etc/rc.d/carpvipdhcp stop ' . escapeshellarg($old_id) . ' 2>&1', $stop_out, $stop_rc);
$start_out = array();
$start_rc = 0;
exec('/usr/local/etc/rc.d/carpvipdhcp start ' . escapeshellarg($new_id) . ' 2>&1', $start_out, $start_rc);
if ($start_rc !== 0) {
    fwrite(STDERR, "keeper start failed (rc={$start_rc}): " . implode(' | ', $start_out) . "\n");
    exit(1);
}

// Mirror the new address into any firewall Host alias the keepers manage. Runs in
// a SEPARATE php process so its MVC Config singleton sees the write_config above
// (the legacy write here is not visible to a model loaded in this same process).
$out = array();
$rc = 0;
exec('/usr/local/opnsense/scripts/OPNsense/CarpVipDhcp/manage_alias.php 2>&1', $out, $rc);
if ($rc !== 0) {
    // Non-fatal: the address has followed and CARP is advertising it; only the
    // firewall alias mirror lags. Surface it so `sync_aliases` can be re-run.
    fwrite(STDERR, "manage_alias failed (rc={$rc}): " . implode(' | ', $out) . "\n");
}

// Parity with a native address change: run the newwanip hooks for the VIP's
// interface now that the VIP, routing, keepers and alias all agree (see the
// header for why this is the hook chain and not rc.newwanip). Non-fatal: the
// address has followed either way. Only when the address changed: a prefix or
// gateway update leaves dynamic DNS and VPN endpoints as they are.
if ($vip_interface !== '' && $old_ip !== $new_ip) {
    // Marker BEFORE the hooks: a hook that hangs or gets the action killed
    // must not hide that the chain was reached.
    // The stable 'carpvipdhcp' ident is a greppable contract (the lab
    // regression suite asserts the marker); log_msg would ident differently.
    openlog('carpvipdhcp', LOG_ODELAY, LOG_USER);
    syslog(LOG_NOTICE, "running newwanip hooks for {$vip_interface} after follow {$old_ip} -> {$new_ip}");
    require_once("plugins.inc");
    plugins_configure('newwanip', false, array($vip_interface));
    syslog(LOG_NOTICE, "newwanip hooks for {$vip_interface} completed");
}

$msg = "updated CARP VIP {$old_ip} -> {$new_ip}";
if ($bits_changed) {
    $msg .= " (prefix /{$new_bits})";
}
if ($gw_entry_changed) {
    $msg .= " and WAN gateway {$old_gw} -> {$new_gw}";
}
echo "{$msg}\n";
