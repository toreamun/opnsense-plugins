<?php

/*
 * Saving keepers through the settings API, on OPNsense's own code: what is refused, on
 * which field, and what config.xml holds afterwards. See core.php for how to run it.
 */

require __DIR__ . '/core.php';

use OPNsense\CarpVipDhcp\CarpVipDhcp;
use OPNsense\Core\Config;

const FIRST = ['enabled' => '1', 'carpVip' => '192.0.2.10', 'leasePolicy' => 'follow', 'clientIdentifier' => 'default'];
const SECOND = ['carpVip' => '192.0.2.11'] + FIRST;

/** Save these fields on that keeper of a pair; the refused fields (a list), or 'saved'. */
function save_on($uuid, $fields, $first = FIRST, $second = SECOND)
{
    stored('1.5.0', keeper_xml(KEEPER_A, $first), keeper_xml(KEEPER_B, $second));
    $answer = post('setKeeper', $uuid, $fields);
    return $answer['result'] === 'saved' ? 'saved' : array_keys($answer['validations'] ?? []);
}

// A normal save, and what the daemon gets of the options.
same(
    save_on(KEEPER_A, ['sendOptions' => 'dhcp-class-identifier "sagem"', 'requestOptions' => 'routers']),
    'saved',
    'options in dhclient syntax are saved'
);
same(saved(KEEPER_A, 'sendOptionsEncoded'), '60:736167656d', 'Send Options as code and bytes');
same(saved(KEEPER_A, 'requestOptionsEncoded'), '3', 'Request Options as codes');
same(saved(KEEPER_B, 'carpVip'), '192.0.2.11', 'the other keeper is untouched');

// Refused, each on its own field.
foreach (
    [
        ['sendOptions', ['sendOptions' => 'no-such-option 1']],
        ['requestOptions', ['requestOptions' => 'no-such-option']],
        ['sendOptions', ['sendOptions' => 'dhcp-client-identifier "x"']],
        ['clientIdentifier', ['clientIdentifier' => 'options']],
        ['carpVip', ['carpVip' => '192.0.2.99']],
        ['carpVip', ['carpVip' => '']],
        ['carpVip', ['carpVip' => '2001:db8::10']],
        ['vmacEgress', ['vmacEgress' => '1']],
        ['hostname', ['hostname' => 'two words']],
        ['chaddrOverride', ['chaddrOverride' => 'no mac']],
        ['chaddrOverride', ['chaddrOverride' => '0011.2233.4455']],
    ] as [$field, $fields]
) {
    same(save_on(KEEPER_A, $fields), ["keeper.$field"], 'refused: ' . json_encode($fields));
}
same(saved(KEEPER_A, 'chaddrOverride'), null, 'a refused save stores nothing');

// A value stored before it was refused: said when its own keeper is edited, not another one.
$dotted = ['chaddrOverride' => '0011.2233.4455'] + FIRST;
same(save_on(KEEPER_A, ['description' => 'x'], $dotted), ['keeper.chaddrOverride'], 'its own keeper is edited');
same(save_on(KEEPER_B, ['description' => 'x'], $dotted), 'saved', 'the other keeper is edited');
$model = new CarpVipDhcp();
same(count($model->performValidation()), 0, 'nothing changed: nothing to refuse');
$refused = [];
foreach ($model->performValidation(true) as $message) {
    $refused[] = $message->getField();
}
same($refused, ['keepers.keeper.' . KEEPER_A . '.chaddrOverride'], 'validating all of it finds the stored fault');

// Sending from the lease MAC with something in the way: only what this save changes is judged.
$sending = ['vmacEgress' => '1', 'chaddrOverride' => ''] + FIRST;
stored('1.5.0', keeper_xml(KEEPER_A, $sending));
same(count((new CarpVipDhcp())->performValidation()), 0, 'a keeper this save does not change');
same(post('toggleKeeper', KEEPER_A)['result'], 'Disabled', 'it can be switched off');

// What two keepers may not share, whichever of them is edited.
foreach (
    [
        ['carpVip', '192.0.2.12'],
        ['aliasName', 'wan_vip'],
        ['defaultRouteMode', 'enforce'],
    ] as [$field, $value]
) {
    $taken = [$field => $value];
    same(save_on(KEEPER_B, $taken, $taken + FIRST), ["keeper.$field"], "$field taken by the first");
    same(save_on(KEEPER_A, $taken, FIRST, $taken + SECOND), ["keeper.$field"], "$field taken by the second");
}
same(
    save_on(KEEPER_A, ['defaultRouteMode' => 'observe'], FIRST, ['defaultRouteMode' => 'enforce'] + SECOND),
    'saved',
    'one may observe while the other enforces'
);

same(
    save_on(KEEPER_A, ['defaultRouteMode' => 'observe'], FIRST, ['defaultRouteMode' => 'observe'] + SECOND),
    'saved',
    'both may observe'
);
foreach (['00:11:22:33:44:55', '00-11-22-AA-BB-CC', ''] as $mac) {
    same(save_on(KEEPER_A, ['chaddrOverride' => $mac]), 'saved', "a MAC address the keeper reads: '$mac'");
}

// Keepers still in the form of model 1.3.0 (the migration was refused, or HA sync brought them
// from a node on an older version): whatever is saved, each keeps its policy and identity.
const OLD_FIRST = ['enabled' => '1', 'carpVip' => '192.0.2.10', 'followIp' => '0', 'demoteOnLeaseLoss' => '1',
    'vendorClass' => 'sagem', 'clientId' => 'user@isp'];
const OLD_SECOND = ['enabled' => '1', 'carpVip' => '192.0.2.11', 'followIp' => '0', 'demoteOnLeaseLoss' => '0',
    'vendorClass' => '', 'clientId' => ''];
foreach (
    [
        'edit' => fn() => post('setKeeper', KEEPER_B, ['description' => 'edited']),
        'switch off' => fn() => post('toggleKeeper', KEEPER_B),
        'add' => fn() => post('addKeeper', null, ['carpVip' => '192.0.2.12'] + FIRST),
        'delete' => fn() => post('delKeeper', KEEPER_B),
    ] as $what => $save
) {
    stored('1.3.0', keeper_xml(KEEPER_A, OLD_FIRST), keeper_xml(KEEPER_B, OLD_SECOND));
    same(in_array($save()['result'], ['saved', 'Disabled', 'deleted'], true), true, "$what: done");
    same(saved(KEEPER_A, 'leasePolicy'), 'enforce', "$what: the other keeper's lease policy is enforce");
    same(saved(KEEPER_A, 'clientIdentifier'), 'options', "$what: its client-id is sent from Send Options");
    same(saved(KEEPER_A, 'sendOptionsEncoded'), '60:736167656d,61:7573657240697370', "$what: with the same bytes");
    if ($what !== 'delete') {
        same(saved(KEEPER_B, 'leasePolicy'), 'enforce', "$what: the keeper itself keeps its lease policy");
        same(saved(KEEPER_B, 'clientIdentifier'), 'none', "$what: and sends no client-id, as before");
    }
}
stored('1.3.0', keeper_xml(KEEPER_A, OLD_FIRST));
$readBefore = ['sendOptions' => 'from-a-newer-version 1', 'sendOptionsEncoded' => '90:01'] + OLD_FIRST;
stored('1.3.0', keeper_xml(KEEPER_A, $readBefore), keeper_xml(KEEPER_B, OLD_SECOND));
post('toggleKeeper', KEEPER_B);
same(saved(KEEPER_A, 'sendOptionsEncoded'), '60:736167656d,61:7573657240697370,90:01', 'stored bytes stay, after the old fields');
stored('1.3.0', keeper_xml(KEEPER_A, OLD_FIRST));
$fields = post('getKeeper', KEEPER_A)['keeper'];
same($fields['leasePolicy']['enforce']['selected'], 1, 'the dialog shows the lease policy in force');
same(
    array_keys(post('setKeeper', KEEPER_A, ['description' => 'x'])['validations'] ?? []),
    ['keeper.sendOptions', 'keeper.clientIdentifier'],
    'a client-id that Send Options cannot hold is refused when its own keeper is edited'
);

// "Enforce reservation and fail over on loss" is gone. A keeper stored with it (before an upgrade, or by HA sync
// from an older node) enforces, and does not stop the user from saving.
const FAILS_OVER = ['leasePolicy' => 'failover'] + FIRST;
stored('1.5.0', keeper_xml(KEEPER_A, FAILS_OVER));
same(array_keys(post('getKeeper', KEEPER_A)['keeper']['leasePolicy']), ['follow', 'enforce'], 'the choices');
same(post('getKeeper', KEEPER_A)['keeper']['leasePolicy']['enforce']['selected'], 1, 'fail over on loss is shown as enforce');
same(save_on(KEEPER_B, ['description' => 'x'], FAILS_OVER), 'saved', 'another keeper can be saved');
same(saved(KEEPER_A, 'leasePolicy'), 'enforce', 'and then enforce is stored');

// Options this version cannot read, stored with their bytes: saving another keeper leaves them.
const UNREADABLE = ['sendOptions' => 'from-a-newer-version 1', 'sendOptionsEncoded' => '60:614062',
    'requestOptions' => 'also-newer', 'requestOptionsEncoded' => '3,250'] + FIRST;
same(save_on(KEEPER_B, ['description' => 'x'], UNREADABLE), 'saved', 'the other keeper is saved');
same(saved(KEEPER_A, 'sendOptionsEncoded'), '60:614062', 'unread Send Options keep their bytes');
same(saved(KEEPER_A, 'requestOptionsEncoded'), '3,250', 'unread Request Options keep their codes');
const NO_BYTES = ['sendOptionsEncoded' => '', 'requestOptionsEncoded' => ''] + UNREADABLE;
same(save_on(KEEPER_B, ['description' => 'x'], NO_BYTES), 'saved', 'and without bytes');
same(saved(KEEPER_A, 'sendOptionsEncoded'), '0:00', 'text with no bytes stops the keeper, never leaves an option out');
same(saved(KEEPER_A, 'requestOptionsEncoded'), '0', 'and so for Request Options');

// A changed text that does not parse, saved without validation: the old bytes are not its own.
stored('1.5.0', keeper_xml(KEEPER_A, UNREADABLE));
$model = new CarpVipDhcp();
foreach ($model->keepers->keeper->iterateItems() as $keeper) {
    $keeper->sendOptions = 'changed 1';
    $keeper->requestOptions = 'changed';
}
$model->serializeToConfig(false, true);
Config::getInstance()->save();
same(saved(KEEPER_A, 'sendOptionsEncoded'), '0:00', 'changed Send Options do not keep the old bytes');
same(saved(KEEPER_A, 'requestOptionsEncoded'), '0', 'changed Request Options do not keep the old codes');

// Add, switch off, delete.
stored('1.5.0', keeper_xml(KEEPER_A, FIRST));
$added = post('addKeeper', null, SECOND);
same($added['result'], 'saved', 'a second keeper is added');
same(saved($added['uuid'], 'arpNudgeInterval'), '120', 'with the defaults of the model');
same(post('toggleKeeper', KEEPER_A)['result'], 'Disabled', 'a keeper is switched off');
same(saved(KEEPER_A, 'enabled'), '0', 'and stored so');
same(post('delKeeper', KEEPER_A)['result'], 'deleted', 'a keeper is deleted');
same(saved(KEEPER_A, 'carpVip'), null, 'and gone');
same(saved($added['uuid'], 'carpVip'), '192.0.2.11', 'the other stays');

finish();
