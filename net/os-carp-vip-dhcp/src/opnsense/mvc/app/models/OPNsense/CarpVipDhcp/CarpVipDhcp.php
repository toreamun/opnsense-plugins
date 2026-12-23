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

use OPNsense\Base\BaseModel;
use OPNsense\Base\FieldTypes\BaseField;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;

/**
 * Model for the CARP-VIP DHCP lease keeper.
 *
 * Most behaviour comes from BaseModel + the field definitions in CarpVipDhcp.xml.
 * Derived values (interface / chaddr / request-IP from the referenced CARP VIP)
 * are resolved at render time in the configd template.
 */
class CarpVipDhcp extends BaseModel
{
    /** The option code of the DHCP client identifier. */
    private const CLIENT_IDENTIFIER_OPTION = 61;

    /**
     * What the encoded fields hold when the text does not parse: code 0, which
     * the daemon refuses, so the keeper reports a configuration error and sends
     * no DHCP instead of quietly leaving the options out (fail safe).
     */
    private const UNPARSEABLE_SEND_ENCODED = '0:00';
    private const UNPARSEABLE_REQUEST_ENCODED = '0';

    /**
     * Each keeper's option texts and their encoded form when the model was loaded, by uuid.
     *
     * @var array<int|string, array<string, string>>
     */
    private array $loadedOptions = [];

    /**
     * Keepers still in the form of model 1.3.0 (their migration was refused, or HA sync
     * brought them from a node on an older version) get the new fields from the old ones,
     * by the rule the keeper.conf template follows: a new field that is stored decides.
     * Every load does this, so the dialog shows what is in force, a save of any keeper
     * keeps it, and the migration only has to store it.
     * {@inheritdoc}
     *
     * @return void
     */
    protected function init()
    {
        $stored = [];
        $byPosition = [];
        foreach (Config::getInstance()->object()->OPNsense->CarpVipDhcp->keepers->keeper ?? [] as $keeper) {
            if ($keeper->count() === 0) {
                continue;   // core loads no keeper from an empty element
            }
            $stored[(string)$keeper->attributes()->uuid] = $keeper;
            $byPosition[] = $keeper;
        }

        $position = 0;
        foreach ($this->keepers->keeper->iterateItems() as $uuid => $keeper) {
            /* A stored keeper without a uuid gets a new one on load, in the same order. */
            $old = $stored[$uuid] ?? $byPosition[$position] ?? null;
            $position++;
            if ($old === null) {
                continue;
            }
            if ((string)$old->leasePolicy === '') {
                $keeper->leasePolicy = LegacyKeeperFields::leasePolicy(
                    (string)$old->followIp,
                    (string)$old->demoteOnLeaseLoss
                );
            }
            if ((string)$old->clientIdentifier === '') {
                $identity = LegacyKeeperFields::identity(
                    (string)$old->vendorClass,
                    (string)$old->clientId,
                    (string)$old->sendOptions,
                    (string)$old->sendOptionsEncoded
                );
                $keeper->clientIdentifier = $identity['clientIdentifier'];
                $keeper->sendOptions = $identity['sendOptions'];
                $keeper->sendOptionsEncoded = $identity['sendOptionsEncoded'];
            }
            $this->loadedOptions[$uuid] = self::optionFields($keeper);
        }
    }

    /**
     * The option texts of a keeper and their encoded form.
     *
     * @return array<string, string>
     */
    private static function optionFields(BaseField $keeper): array
    {
        return [
            'send' => (string)$keeper->sendOptions,
            'sendEncoded' => (string)$keeper->sendOptionsEncoded,
            'request' => (string)$keeper->requestOptions,
            'requestEncoded' => (string)$keeper->requestOptionsEncoded,
        ];
    }

    /**
     * One keeper's parsed [Send Options, Request Options] (see DhcpOptions). A
     * dhcp-client-identifier line belongs in Send Options only when the Client
     * identifier is From Send Options; otherwise the keeper sends its own 61 or
     * none.
     *
     * @return array{
     *     array{options: list<array{int, string}>, errors: list<string>},
     *     array{codes: list<int>, errors: list<string>}
     * }
     */
    private static function parsedOptions(BaseField $keeper): array
    {
        $refused = (string)$keeper->clientIdentifier === 'options' ? [] : [
            self::CLIENT_IDENTIFIER_OPTION =>
                'dhcp-client-identifier (option 61) needs Client identifier set to From Send Options',
        ];
        return [
            DhcpOptions::parseSendOptions((string)$keeper->sendOptions, $refused),
            DhcpOptions::parseRequestOptions((string)$keeper->requestOptions),
        ];
    }

    /**
     * The daemon is IPv4 DHCP only, so a keeper must reference an IPv4 CARP VIP.
     * Send Options and Request Options must parse (DhcpOptions), and a Client
     * identifier From Send Options needs its dhcp-client-identifier line there.
     * Sending from the lease MAC has its requirements (VmacEgressRules). The daemon
     * reads a MAC address in pairs only, not the dotted form core accepts too.
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $ours = [
            ...$this->optionMessages(),
            ...$this->fieldMessages((bool)$validateFullModel),
            ...$this->conflictMessages(),
            ...$this->vmacEgressMessages(),
        ];
        foreach ($ours as $message) {
            $messages->appendMessage($message);
        }
        return $messages;
    }

    /**
     * Send Options and Request Options that do not parse, and a Client identifier From Send
     * Options without its line there.
     *
     * @return list<Message>
     */
    private function optionMessages(): array
    {
        $messages = [];
        foreach ($this->keepers->keeper->iterateItems() as $keeper) {
            $base = $keeper->__reference;
            list($send, $request) = self::parsedOptions($keeper);
            foreach ($send['errors'] as $error) {
                $messages[] = new Message($error, $base . '.sendOptions');
            }
            foreach ($request['errors'] as $error) {
                $messages[] = new Message($error, $base . '.requestOptions');
            }
            $codes = array_column($send['options'], 0);
            if (
                (string)$keeper->clientIdentifier === 'options'
                && !in_array(self::CLIENT_IDENTIFIER_OPTION, $codes, true)
            ) {
                $messages[] = new Message(
                    gettext('From Send Options needs a dhcp-client-identifier line in Send Options.'),
                    $base . '.clientIdentifier'
                );
            }
        }
        return $messages;
    }

    /**
     * What a field may not hold, for the fields this save changes, or for all of them.
     *
     * @return list<Message>
     */
    private function fieldMessages(bool $validateFullModel): array
    {
        $messages = [];
        foreach ($this->getFlatNodes() as $key => $node) {
            if (!$validateFullModel && !$node->isFieldChanged()) {
                continue;
            }
            $name = $node->getInternalXMLTagName();
            $value = (string)$node;
            if ($name === 'chaddrOverride' && str_contains($value, '.')) {
                $messages[] = new Message(
                    gettext('Write the MAC address in pairs, as in 00:11:22:33:44:55.'),
                    $key
                );
            }
            if ($name === 'carpVip' && $value !== '' && !filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $messages[] = new Message(
                    gettext('This plugin supports IPv4 DHCP only; select an IPv4 CARP virtual IP.'),
                    $key
                );
            }
        }
        return $messages;
    }

    /**
     * What at most one keeper may have: two keepers on one VIP or alias would flap it, and
     * there is a single default route to enforce (observe is unlimited). Checked for disabled
     * keepers too, so the conflict shows when it is made, not when one is enabled.
     *
     * @return list<Message>
     */
    private function conflictMessages(): array
    {
        $messages = [];
        $unique = [
            'carpVip' => gettext('Another keeper already manages this CARP virtual IP.'),
            'aliasName' => gettext('Another keeper already syncs this firewall alias.'),
            'defaultRouteMode' => gettext('Only one keeper may enforce the default route (they would fight over '
                . 'the single default). Set the other keepers to off or observe.'),
        ];
        foreach ($unique as $name => $message) {
            $keepersByValue = [];
            foreach ($this->keepers->keeper->iterateItems() as $keeper) {
                $value = (string)$keeper->$name;
                if ($name === 'defaultRouteMode' ? $value === 'enforce' : $value !== '') {
                    $keepersByValue[$value][] = $keeper->__reference;
                }
            }
            foreach ($keepersByValue as $references) {
                if (count($references) < 2) {
                    continue;
                }
                // On each of them: core drops a message about another keeper than the one saved.
                foreach ($references as $reference) {
                    $messages[] = new Message($message, "$reference.$name");
                }
            }
        }
        return $messages;
    }

    /**
     * Send from the lease MAC while master (experimental): its requirements.
     *
     * @return list<Message>
     */
    private function vmacEgressMessages(): array
    {
        list($vips, $interfaces) = self::vipsAndInterfaces();
        return array_map(
            fn($error) => new Message($error[1], $error[0]),
            VmacEgressRules::errors(self::keepersForVmacRules($this), $vips, $interfaces)
        );
    }

    /**
     * Each keeper as VmacEgressRules takes it. "changed": the fields the rules depend
     * on that this save changes (a new keeper's fields count as changed), so only what
     * is being saved is judged.
     *
     * @return list<array{
     *     ref: string, vmacEgress: bool, enabled: bool, carpVip: string, chaddrOverride: string, changed: list<string>
     * }>
     */
    private static function keepersForVmacRules(self $model): array
    {
        $keepers = [];
        foreach ($model->keepers->keeper->iterateItems() as $keeper) {
            $changed = [];
            foreach (['enabled', 'carpVip', 'chaddrOverride', 'vmacEgress'] as $name) {
                if ($keeper->$name->isFieldChanged()) {
                    $changed[] = $name;
                }
            }
            $keepers[] = [
                'ref' => $keeper->__reference,
                'vmacEgress' => (string)$keeper->vmacEgress === '1',
                'enabled' => (string)$keeper->enabled === '1',
                'carpVip' => (string)$keeper->carpVip,
                'chaddrOverride' => (string)$keeper->chaddrOverride,
                'changed' => $changed,
            ];
        }
        return $keepers;
    }

    /**
     * The configured virtual IPs and interfaces (key => device and address type), as
     * the keeper.conf template reads them, for VmacEgressRules.
     *
     * @return array{list<array<string, string>>, array<string, array<string, string>>}
     */
    private static function vipsAndInterfaces(): array
    {
        $config = Config::getInstance()->object();
        $vips = [];
        if (isset($config->virtualip->vip)) {
            foreach ($config->virtualip->vip as $vip) {
                $vips[] = [
                    'mode' => (string)$vip->mode,
                    'subnet' => (string)$vip->subnet,
                    'interface' => (string)$vip->interface,
                    'vhid' => (string)$vip->vhid,
                ];
            }
        }
        $ifaces = [];
        if (isset($config->interfaces)) {
            foreach ($config->interfaces->children() as $key => $iface) {
                $ifaces[$key] = [
                    'if' => (string)$iface->if,
                    'ipaddr' => (string)$iface->ipaddr,
                    'ipaddrv6' => (string)$iface->ipaddrv6,
                ];
            }
        }
        return [$vips, $ifaces];
    }

    /**
     * Write the keeper.conf form of each keeper's Send Options and Request
     * Options into the derived *Encoded fields before saving, so every save path
     * (the dialog, the API, any save with validation off) stores what the
     * template renders; HA sync copies the saved fields. Text that does not parse
     * is refused by the validation of a normal save. If it is saved anyway, a text
     * that is as it was loaded keeps its encoded form (it is another keeper that is
     * being saved, and this one goes on sending what it sends); otherwise the
     * UNPARSEABLE_*_ENCODED marker makes the keeper report a configuration error.
     * {@inheritdoc}
     */
    public function serializeToConfig($validateFullModel = false, $disable_validation = false)
    {
        foreach ($this->keepers->keeper->iterateItems() as $uuid => $keeper) {
            list($send, $request) = self::parsedOptions($keeper);
            $loaded = $this->loadedOptions[$uuid] ?? null;
            if (!$send['errors']) {
                $keeper->sendOptionsEncoded = DhcpOptions::encodeSendOptions($send['options']);
            } elseif ($loaded !== null && $loaded['send'] === (string)$keeper->sendOptions) {
                $keeper->sendOptionsEncoded = $loaded['sendEncoded'] ?: self::UNPARSEABLE_SEND_ENCODED;
            } else {
                $keeper->sendOptionsEncoded = self::UNPARSEABLE_SEND_ENCODED;
            }
            if (!$request['errors']) {
                $keeper->requestOptionsEncoded = DhcpOptions::encodeRequestOptions($request['codes']);
            } elseif ($loaded !== null && $loaded['request'] === (string)$keeper->requestOptions) {
                $keeper->requestOptionsEncoded = $loaded['requestEncoded'] ?: self::UNPARSEABLE_REQUEST_ENCODED;
            } else {
                $keeper->requestOptionsEncoded = self::UNPARSEABLE_REQUEST_ENCODED;
            }
        }
        return parent::serializeToConfig($validateFullModel, $disable_validation);
    }
}
