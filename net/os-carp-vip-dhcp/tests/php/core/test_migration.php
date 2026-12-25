<?php

/*
 * The migration of keepers stored by model 1.3.0 and older, on OPNsense's own code: the
 * lease policy and the DHCP identity stay what they were. See core.php for how to run it.
 */

require __DIR__ . '/core.php';

use OPNsense\Core\Config;

const FOLLOWS = ['enabled' => '1', 'carpVip' => '192.0.2.10', 'followIp' => '1', 'demoteOnLeaseLoss' => '0',
    'vendorClass' => '', 'clientId' => 'mac'];
const FAILS_OVER = ['enabled' => '1', 'carpVip' => '192.0.2.11', 'followIp' => '0', 'demoteOnLeaseLoss' => '1',
    'vendorClass' => 'sagem', 'clientId' => 'isp-login.1'];

// Two keepers, each with its own policy and identity.
stored('1.3.0', keeper_xml(KEEPER_A, FOLLOWS), keeper_xml(KEEPER_B, FAILS_OVER));
same(migrate(), true, 'a 1.3.0 configuration migrates');
same(saved(KEEPER_A, 'leasePolicy'), 'follow', 'follow stays follow');
same(saved(KEEPER_A, 'clientIdentifier'), 'default', 'client-id mac is the default');
same(saved(KEEPER_A, 'sendOptions'), '', 'no options are added');
same(saved(KEEPER_B, 'leasePolicy'), 'failover', 'demote on loss is fail over');
same(saved(KEEPER_B, 'clientIdentifier'), 'options', 'a client-id text is sent from Send Options');
same(
    saved(KEEPER_B, 'sendOptions'),
    "dhcp-class-identifier \"sagem\"\ndhcp-client-identifier \"isp-login.1\"",
    'the vendor class and the client-id text are Send Options lines'
);
same(saved(KEEPER_B, 'sendOptionsEncoded'), '60:736167656d,61:6973702d6c6f67696e2e31', 'the bytes the daemon sends');
same(saved(KEEPER_A, 'followIp'), null, 'the old fields are gone');
same(migrate(), false, 'a migrated configuration is left alone');

// The old fields missing altogether read as off and empty, as the 1.3.0 template rendered them.
stored('1.3.0', keeper_xml(KEEPER_A, ['enabled' => '1', 'carpVip' => '192.0.2.10']));
same(migrate(), true, 'a keeper without the old fields migrates');
same(saved(KEEPER_A, 'leasePolicy'), 'enforce', 'neither follow nor demote is enforce');
same(saved(KEEPER_A, 'clientIdentifier'), 'none', 'no client-id is none');

// One value the new fields cannot hold refuses the whole migration: nothing is half done.
stored('1.3.0', keeper_xml(KEEPER_A, ['clientId' => 'user@isp'] + FOLLOWS), keeper_xml(KEEPER_B, FAILS_OVER));
same(migrate(), false, 'a client-id that Send Options cannot hold refuses the migration');
same(saved(KEEPER_A, 'clientId'), 'user@isp', 'the refused keeper keeps its old fields');
same(saved(KEEPER_B, 'clientId'), 'isp-login.1', 'and so does the other');

// The new fields decide where they are stored, whatever version the configuration says.
foreach (['1.3.0', '0.0.0'] as $version) {
    stored($version, keeper_xml(KEEPER_A, ['enabled' => '1', 'carpVip' => '192.0.2.10', 'leasePolicy' => 'failover',
        'clientIdentifier' => 'default', 'sendOptions' => 'dhcp-class-identifier "sagem"']));
    same(migrate(), true, "a new keeper stored as version $version migrates");
    same(saved(KEEPER_A, 'leasePolicy'), 'failover', "its lease policy is kept, version $version");
    same(saved(KEEPER_A, 'clientIdentifier'), 'default', "its client identifier is kept, version $version");
    same(saved(KEEPER_A, 'sendOptions'), 'dhcp-class-identifier "sagem"', "its options are kept, version $version");
}

// Keepers without a uuid are told apart by their place; core skips an element with nothing in it.
stored('1.3.0', '<keeper/>', str_replace(' uuid="' . KEEPER_A . '"', '', keeper_xml(KEEPER_A, FAILS_OVER)));
same(migrate(), true, 'a keeper without a uuid migrates');
same(
    (string)Config::getInstance()->object()->OPNsense->CarpVipDhcp->keepers->keeper->leasePolicy,
    'failover',
    'with its own policy'
);

// From 1.4.0 the policy and the identity are already in the new fields.
stored('1.4.0', keeper_xml(KEEPER_A, ['enabled' => '1', 'carpVip' => '192.0.2.10', 'leasePolicy' => 'failover',
    'clientIdentifier' => 'none']));
same(migrate(), true, 'a 1.4.0 configuration migrates');
same(saved(KEEPER_A, 'leasePolicy'), 'failover', 'its lease policy is kept');
same(saved(KEEPER_A, 'clientIdentifier'), 'none', 'its client identifier is kept');

finish();
