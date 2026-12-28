<?php

/**
 * Register each enabled keeper as a system service of its own, so it shows up in the
 * Services overview and can be (re)started from the GUI / pluginctl.
 *
 * @return list<array<string, mixed>>
 */
function carpvipdhcp_services(): array
{
    // Core calls this without a try, so anything thrown here would take down the list of
    // every service. \Throwable: a class that cannot be loaded (its file is missing in the
    // middle of an upgrade) is an \Error, not an \Exception.
    try {
        return carpvipdhcp_keeper_services();
    } catch (\Throwable $e) {
        error_log($e);
        return [];
    }
}

/**
 * The rows of carpvipdhcp_services(), one per enabled keeper.
 *
 * @return list<array<string, mixed>>
 */
function carpvipdhcp_keeper_services(): array
{
    $services = [];
    $model = new \OPNsense\CarpVipDhcp\CarpVipDhcp();
    foreach ($model->keepers->keeper->iterateItems() as $keeper) {
        if ((string)$keeper->enabled !== '1') {
            continue;
        }
        $ip = (string)$keeper->carpVip;
        $id = \OPNsense\CarpVipDhcp\KeeperFiles::keeperId($ip);
        $services[] = [
            'name' => 'carpvipdhcp',
            'description' => gettext('CARP-VIP DHCP keeper') . ' (' . $ip . ')',
            'pidfile' => \OPNsense\CarpVipDhcp\KeeperFiles::runFile($id, 'pid'),
            'id' => $id,
            // With the id, so each row controls only its own keeper, not all of them.
            'configd' => [
                'restart' => ['carpvipdhcp restart_keeper ' . $id],
                'start' => ['carpvipdhcp start_keeper ' . $id],
                'stop' => ['carpvipdhcp stop_keeper ' . $id],
            ],
        ];
    }
    return $services;
}

/**
 * Expose the keeper config as an OPTIONAL HA (XMLRPC) sync item.
 *
 * This only adds a checkbox under System > High Availability > Settings. The config is
 * safe to replicate: carpVip stores the VIP's ADDRESS (not a per-node UUID), and the
 * template derives interface, VHID, chaddr and request IP from it on each node.
 *
 * Nothing syncs by itself: OPNsense pushes config only from System > High Availability >
 * Status and from the cron job "HA update and reconfigure backup"; both reload the
 * backup's templates and restart its keepers by id. "Synchronize and reconfigure all"
 * reads the backup's service list BEFORE it syncs, so a keeper added or enabled on the
 * master is not started there; start it from its own row afterwards.
 *
 * The 'services' list below is inert: core normalises it and pluginctl -x prints it, but
 * no sync path acts on it.
 *
 * The CARP virtual IPs are intentionally NOT part of this, and should not be synced: a sync
 * overwrites the VIP's address on the other node. With the follow policy each node updates
 * its own VIP and converges on the shared lease, so the synced carpVip matches.
 *
 * @return list<array<string, mixed>>
 */
function carpvipdhcp_xmlrpc_sync(): array
{
    return [[
        'description' => gettext('CARP-VIP DHCP lease keepers'),
        'section' => 'OPNsense.CarpVipDhcp',
        'id' => 'carpvipdhcp',
        'services' => ['carpvipdhcp'],
    ]];
}
