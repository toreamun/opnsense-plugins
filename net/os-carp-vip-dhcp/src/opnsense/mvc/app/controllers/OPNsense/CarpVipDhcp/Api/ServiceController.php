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

namespace OPNsense\CarpVipDhcp\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

/**
 * Service API: control the keeper daemons (start/stop/restart/reconfigure/status).
 *
 * On reconfigure the base renders the configd template and then starts/stops the
 * daemons based on serviceEnabled(). Since keepers are a list, the service counts
 * as "enabled" when at least one keeper is enabled. Backend actions are defined in
 * src/opnsense/service/conf/actions.d/actions_carpvipdhcp.conf.
 */
class ServiceController extends ApiMutableServiceControllerBase
{
    use DeniesReadOnlyUser;

    protected static $internalServiceClass = '\OPNsense\CarpVipDhcp\CarpVipDhcp';
    protected static $internalServiceTemplate = 'OPNsense/CarpVipDhcp';
    protected static $internalServiceName = 'carpvipdhcp';

    /**
     * Reconfigure as usual, then create/refresh the firewall aliases that mirror
     * each keeper's VIP address, so rules pointed at them are ready to use.
     * @return array<string, mixed>
     */
    public function reconfigureAction()
    {
        if ($this->request->isPost()) {
            // The aliases are saved in the configuration, by a script that does not know the user.
            $this->throwReadOnly();
        }
        $response = parent::reconfigureAction();
        // Also when the answer is "failed": one keeper that did not start fails the whole
        // reconfigure, and the others run. Not on a GET, which changes nothing.
        if ($this->request->isPost()) {
            $answer = trim((string)(new Backend())->configdRun('carpvipdhcp sync_aliases'));
            if ($answer !== 'OK') {
                // No reason to fail the Apply: the keepers run without it. The script logs why.
                openlog('carpvipdhcp', LOG_ODELAY, LOG_USER);
                syslog(LOG_ERR, "Apply could not sync the firewall aliases ({$answer})");
            }
        }
        return $response;
    }

    /**
     * The service is enabled when at least one keeper is enabled.
     * @return bool
     */
    protected function serviceEnabled()
    {
        foreach ($this->getModel()->keepers->keeper->iterateItems() as $keeper) {
            if ((string)$keeper->enabled === '1') {
                return true;
            }
        }
        return false;
    }
}
