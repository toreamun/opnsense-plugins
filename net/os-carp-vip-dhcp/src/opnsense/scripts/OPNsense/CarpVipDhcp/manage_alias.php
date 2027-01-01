#!/usr/local/bin/php
<?php

/*
 * manage_alias.php
 *
 * For every ENABLED keeper with an aliasName, ensure that a firewall Host alias of that
 * name exists and holds the keeper's current carpVip, so NAT and rules that point at the
 * alias follow the address.
 *
 * The plugin never deletes aliases - they may be referenced elsewhere - so clearing
 * aliasName just leaves a stale alias the operator can remove by hand.
 *
 * Run standalone (configd action `carpvipdhcp sync_aliases`) so it reads the
 * current on-disk config.
 */

require_once('config.inc');
require_once('util.inc');

use OPNsense\CarpVipDhcp\ScriptLog;
use OPNsense\CarpVipDhcp\SyncedAlias;
use OPNsense\Core\Config;
use OPNsense\Core\Backend;
use OPNsense\Firewall\Alias;

// Locked until the save or the exit: what somebody saves meanwhile would be lost.
$cfg = Config::getInstance()->lock()->object();

// Collect desired alias name -> IP from enabled keepers.
$wanted = [];
if (isset($cfg->OPNsense->CarpVipDhcp->keepers->keeper)) {
    foreach ($cfg->OPNsense->CarpVipDhcp->keepers->keeper as $keeper) {
        $name = trim((string)$keeper->aliasName);
        $ip = trim((string)$keeper->carpVip);
        if ((string)$keeper->enabled === '1' && $name !== '' && $ip !== '') {
            $wanted[$name] = $ip;
        }
    }
}
if (empty($wanted)) {
    exit(0);
}

$mdl = new Alias(true);   // without the table counters, which take a call to configd
$existing = [];
foreach ($mdl->aliases->alias->iterateItems() as $item) {
    $existing[(string)$item->name] = $item;
}

$created = false;
$changed = false;
foreach ($wanted as $name => $ip) {
    if (isset($existing[$name])) {
        $item = $existing[$name];
        if (!SyncedAlias::isOurs((string)$item->description)) {
            // Not made by the plugin: adopt it, so an operator can pre-create the alias and
            // the NAT/rules that reference it before the keeper first runs (naming it in a
            // keeper takes the right to edit aliases: SettingsController). Only a Host
            // alias: taking over another type would change its meaning.
            if ((string)$item->type !== 'host') {
                ScriptLog::report(LOG_WARNING, sprintf(
                    "alias sync: alias '%s' exists as a '%s' alias (not Host) -- leaving it untouched",
                    $name,
                    (string)$item->type
                ));
                continue;
            }
            $item->description = SyncedAlias::DESCRIPTION;
            $item->content = $ip;
            $changed = true;
            ScriptLog::report(LOG_NOTICE, sprintf("alias sync: adopted pre-existing Host alias '%s'", $name));
            continue;
        }
        if ((string)$item->type !== 'host' || (string)$item->content !== $ip) {
            $item->type = 'host';
            $item->content = $ip;
            $changed = true;
        }
    } else {
        $item = $mdl->aliases->alias->Add();
        $item->name = $name;
        $item->type = 'host';
        $item->content = $ip;
        $item->description = SyncedAlias::DESCRIPTION;
        $created = true;
    }
}

if (!$created && !$changed) {
    exit(0);
}

$messages = $mdl->performValidation();
if ($messages->count() > 0) {
    foreach ($messages as $message) {
        ScriptLog::report(
            LOG_ERR,
            sprintf('alias sync: validation: %s %s', $message->getField(), $message->getMessage())
        );
    }
    exit(1);
}

$mdl->serializeToConfig();
Config::getInstance()->save();

// A full filter reload renders the alias definitions from the saved config, and is
// state-preserving. A bare `refresh_aliases` only reloads the LAST-RENDERED tables, so pf
// would keep the old address.
// OK says that the reload ran; when pf refuses the rules, core keeps the old ones and
// raises a notice of its own.
$answer = trim((string)(new Backend())->configdRun('filter reload'));
if ($answer !== 'OK') {
    // A repeated sync finds the alias up to date and reloads nothing, so say what does.
    ScriptLog::report(LOG_ERR, "alias sync: the alias is saved, but the filter reload failed ({$answer}); "
        . "pf may still use the old address until you apply on Firewall: Aliases");
    exit(1);
}
echo $created ? "alias created + reloaded\n" : "alias updated + reloaded\n";
