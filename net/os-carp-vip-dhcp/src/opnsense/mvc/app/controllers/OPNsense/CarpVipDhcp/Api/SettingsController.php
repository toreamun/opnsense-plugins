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

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\FieldTypes\BaseField;
use OPNsense\Base\UserException;
use OPNsense\CarpVipDhcp\SyncedAlias;
use OPNsense\Core\ACL;
use OPNsense\Core\Config;

/**
 * Settings API for the CARP-VIP DHCP lease keepers (grid CRUD over keepers.keeper).
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelClass = 'OPNsense\CarpVipDhcp\CarpVipDhcp';
    protected static $internalModelName = 'carpvipdhcp';

    /**
     * Why this user may not have the keeper write to the alias it names, or null. The alias
     * sync runs as root and overwrites a Host alias of that name, so naming one that somebody
     * else made takes the right to edit aliases. Only what this save changes is judged: a new
     * name, or a keeper that is switched on.
     */
    private function aliasRefusal(string $uuid, string $name, bool $enabled): ?string
    {
        foreach (Config::getInstance()->object()->OPNsense->CarpVipDhcp->keepers->keeper ?? [] as $stored) {
            if (
                (string)$stored->attributes()->uuid === $uuid
                && (string)$stored->aliasName === $name
                && (!$enabled || (string)$stored->enabled === '1')
            ) {
                return null;
            }
        }
        if (
            !SyncedAlias::wouldTakeOver($name)
            || (new ACL())->isPageAccessible($this->getUserName(), '/api/firewall/alias/set_item')
        ) {
            return null;
        }
        return sprintf(
            gettext("The firewall alias '%s' exists already and would be overwritten: "
                . 'that takes the privilege "Firewall: Alias: Edit".'),
            $name
        );
    }

    /**
     * Every save through the API passes here, except the switch (toggleKeeperAction).
     * {@inheritdoc}
     *
     * @param BaseField|null $node
     * @param string|null $prefix
     * @param bool $validateFullModel
     * @return array<string, mixed>
     */
    protected function validate($node = null, $prefix = null, $validateFullModel = false)
    {
        $result = parent::validate($node, $prefix, $validateFullModel);
        $keepers = ["$prefix.aliasName" => $node];
        if ($node === null) {   // core's setAction: the whole model
            $keepers = [];
            foreach ($this->getModel()->keepers->keeper->iterateItems() as $uuid => $keeper) {
                $keepers[static::$internalModelName . ".keepers.keeper.$uuid.aliasName"] = $keeper;
            }
        }
        foreach ($keepers as $field => $keeper) {
            $fields = $keeper->getNodeContent();
            $refusal = $this->aliasRefusal(
                (string)$keeper->getAttribute('uuid'),
                $fields['aliasName'] ?? '',
                ($fields['enabled'] ?? '') === '1'
            );
            if ($refusal !== null) {
                $result['result'] = 'failed';
                $result['validations'][$field] ??= $refusal;
            }
        }
        return $result;
    }

    /**
     * @return array<string, mixed>
     */
    public function searchKeeperAction()
    {
        return $this->searchBase(
            'keepers.keeper',
            ['enabled', 'carpVip', 'leasePolicy', 'aliasName', 'description']
        );
    }

    /**
     * @param string|null $uuid null for a new keeper
     * @return array<string, mixed>
     */
    public function getKeeperAction($uuid = null)
    {
        return $this->getBase('keeper', 'keepers.keeper', $uuid);
    }

    /**
     * @return array<string, mixed>
     */
    public function addKeeperAction()
    {
        return $this->addBase('keeper', 'keepers.keeper');
    }

    /**
     * @param string $uuid
     * @return array<string, mixed>
     */
    public function setKeeperAction($uuid)
    {
        return $this->setBase('keeper', 'keepers.keeper', $uuid);
    }

    /**
     * @param string $uuid
     * @return array<string, mixed>
     */
    public function delKeeperAction($uuid)
    {
        return $this->delBase('keepers.keeper', $uuid);
    }

    /**
     * Core switches a keeper without validating it, so the alias it names is judged here.
     *
     * @param string $uuid one, or more with commas between
     * @param string|null $enabled '1' or '0', null to switch
     * @return array<string, mixed>
     * @throws UserException when this user may not have the keeper overwrite the alias it names
     */
    public function toggleKeeperAction($uuid, $enabled = null)
    {
        if ($this->request->isPost()) {
            Config::getInstance()->lock();   // before the model is read: core keeps it for the save
        }
        foreach ($this->request->isPost() ? explode(',', $uuid) : [] as $one) {
            $keeper = "keepers.keeper.$one";
            $isOn = (string)$this->getModel()->getNodeByReference("$keeper.enabled") === '1';
            $refusal = $this->aliasRefusal(
                $one,
                (string)$this->getModel()->getNodeByReference("$keeper.aliasName"),
                (bool)($enabled ?? !$isOn)
            );
            if ($refusal !== null) {
                throw new UserException($refusal, gettext('Sync firewall alias'));
            }
        }
        return $this->toggleBase('keepers.keeper', $uuid, $enabled);
    }
}
