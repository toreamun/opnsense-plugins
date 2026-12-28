#!/usr/local/bin/php
<?php

/*
 * follow_update.php <old_ip> <new_ip> [<old_gw> <new_gw> <new_bits>]
 *
 * Run by a keeper with the follow policy when its lease has another address than the CARP
 * VIP, or another subnet mask or router. "-" (or an empty string) marks a part that does not
 * change; without the last three only the address moves. <old_gw> is the configured gateway
 * or, when there is no single one, the last router the ISP named (on an address follow only).
 *
 * Both HA nodes run this independently and converge on the same address because they share
 * the chaddr (one ISP lease per chaddr).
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
