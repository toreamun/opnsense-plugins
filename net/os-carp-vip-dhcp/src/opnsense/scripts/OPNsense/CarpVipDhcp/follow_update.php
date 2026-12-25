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
 * last router the ISP named, on an address follow only), and the new prefix length
 * when the lease's subnet mask differs from the VIP's prefix: the WAN gateway and the VIP's subnet_bits
 * are updated too and routing is reapplied, so outbound keeps working (parity
 * with a plain DHCP interface). "-" (or an empty string) marks a part that does
 * not change; old_ip == new_ip with a new prefix or gateway is a network-only
 * update. Without those args only the address moves.
 *
 * After an address move (not a prefix- or gateway-only update) the newwanip hooks run for
 * the VIP's interface (dynamic DNS, VPN endpoints, ...), completing the parity: those
 * consumers learn about the new address just as they would after a native lease change.
 *
 * The arguments are FollowRequest, the steps FollowUpdate.
 */

require_once("config.inc");
require_once("util.inc");
require_once("interfaces.inc");

use OPNsense\CarpVipDhcp\FollowRequest;
use OPNsense\CarpVipDhcp\FollowUpdate;
use OPNsense\CarpVipDhcp\ScriptLog;

try {
    $request = FollowRequest::fromArguments($argv);
} catch (\InvalidArgumentException $e) {
    ScriptLog::report(LOG_ERR, $e->getMessage());
    exit(1);
}
if ($request->changesNothing()) {
    exit(0);
}
$follow = new FollowUpdate($request);   // kept to the end: it holds the lock
exit($follow->run());
