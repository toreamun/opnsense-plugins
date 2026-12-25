<?php

/*
 * Who may name an existing firewall alias in a keeper: the alias sync overwrites a Host alias
 * of that name, so it takes the right to edit aliases, judged by OPNsense's own access list.
 * See core.php for how to run it.
 */

require __DIR__ . '/core.php';

use OPNsense\Base\UserException;
use OPNsense\CarpVipDhcp\Api\SettingsController;
use OPNsense\Core\Config;
use OPNsense\Mvc\Request;

const KEEPER = ['enabled' => '1', 'carpVip' => '192.0.2.10', 'leasePolicy' => 'follow', 'clientIdentifier' => 'default'];
const NAMED = ['aliasName' => 'office'] + KEEPER;
const OFF = ['enabled' => '0'] + NAMED;
const REFUSED = ['keeper.aliasName'];

class SettingsAs extends SettingsController
{
    public function __construct(private $user)
    {
        $this->request = new Request();
    }

    public function getUserName()
    {
        global $scratch, $locked;
        $locked[] = !flock(fopen("$scratch/config.xml", 'r+'), LOCK_EX | LOCK_NB);
        return $this->user;
    }
}

/** config.xml with one keeper, an alias "office" (null: none) and three users of the page. */
function setting($keeper, $type = 'host', $description = 'the office')
{
    global $scratch;
    stored('1.5.0', keeper_xml(KEEPER_A, $keeper));
    $users = '';
    $privileges = [
        'editor' => ['page-user-carpvipdhcp'],
        'viewer' => ['page-user-carpvipdhcp', 'page-firewall-aliases'],
        'firewaller' => ['page-user-carpvipdhcp', 'page-firewall-alias-edit'],
        'admin' => ['page-all'],
    ];
    foreach (array_keys($privileges) as $i => $name) {
        $users .= "<user><name>$name</name><uid>200$i</uid><priv>" . implode(',', $privileges[$name]) . '</priv></user>';
    }
    $alias = $type === null ? '' : '<Firewall><Alias version="1.0.0"><aliases>'
        . '<alias uuid="cccccccc-cccc-4ccc-8ccc-cccccccccccc"><enabled>1</enabled><name>office</name>'
        . "<type>$type</type><content>198.51.100.7</content><description>$description</description></alias>"
        . '</aliases></Alias></Firewall>';
    $config = file_get_contents("$scratch/config.xml");
    $config = str_replace('<opnsense>', "<opnsense><system>$users</system>", $config);
    file_put_contents("$scratch/config.xml", str_replace('<OPNsense>', "<OPNsense>$alias", $config));
    Config::getInstance()->forceReload();
}

/** The action by that user: its result, the refused fields (a list), or the exception's text. */
function by($user, $action, $uuid, $fields = null, ...$more)
{
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_POST = $_REQUEST = $fields === null ? [] : ['keeper' => $fields];
    $arguments = $uuid === null ? [] : [$uuid, ...$more];
    try {
        $answer = (new SettingsAs($user))->{"{$action}Action"}(...$arguments);
    } catch (UserException $e) {
        return $e->getMessage();
    }
    return isset($answer['validations']) ? array_keys($answer['validations']) : $answer['result'];
}

// Naming an alias somebody else made.
foreach (['editor' => REFUSED, 'viewer' => REFUSED, 'firewaller' => 'saved', 'admin' => 'saved'] as $user => $want) {
    setting(KEEPER);
    same(by($user, 'setKeeper', KEEPER_A, ['aliasName' => 'office']), $want, "$user names it");
    same(saved(KEEPER_A, 'aliasName'), $want === 'saved' ? 'office' : null, "$user: what is stored");
    setting(KEEPER);
    $second = ['carpVip' => '192.0.2.11'] + NAMED;
    same(by($user, 'addKeeper', null, $second), $want, "$user names it in a new keeper");
    setting(KEEPER);
    same(by($user, 'setKeeper', KEEPER_B, $second), $want, "$user names it in a new keeper with a uuid");
}

// Core's general "set", which writes the whole model, is open to a user of the page too.
foreach (['editor' => 'failed', 'firewaller' => 'saved'] as $user => $want) {
    foreach ([KEEPER_A => ['aliasName' => 'office'], KEEPER_B => ['carpVip' => '192.0.2.11'] + NAMED] as $uuid => $fields) {
        setting(KEEPER);
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = $_REQUEST = ['carpvipdhcp' => ['keepers' => ['keeper' => [$uuid => $fields]]]];
        $what = "$user sets the whole model: " . ($uuid === KEEPER_A ? 'the keeper' : 'a new keeper');
        $answer = (new SettingsAs($user))->setAction();
        same($answer['result'], $want, $what);
        same(array_keys($answer['validations'] ?? []) !== [], $want === 'failed', "$what: with the reason");
        $names = [];
        Config::getInstance()->forceReload();
        foreach (Config::getInstance()->object()->OPNsense->CarpVipDhcp->keepers->keeper as $keeper) {
            $names[] = (string)$keeper->aliasName;
        }
        same(in_array('office', $names, true), $want === 'saved', "$what: what is stored");
    }
}

// What is nobody else's, or is left alone by the sync, takes no such right.
setting(KEEPER, null);
same(by('editor', 'setKeeper', KEEPER_A, ['aliasName' => 'office']), 'saved', 'a name that is free');
setting(KEEPER, 'host', 'Managed by os-carp-vip-dhcp (current CARP VIP address)');
same(by('editor', 'setKeeper', KEEPER_A, ['aliasName' => 'office']), 'saved', "the plugin's own alias");
setting(KEEPER, 'network');
same(by('editor', 'setKeeper', KEEPER_A, ['aliasName' => 'office']), 'saved', 'an alias that is no Host alias');
setting(KEEPER);
same(by('editor', 'setKeeper', KEEPER_A, ['aliasName' => 'Office']), 'saved', 'another name: case counts');

// A keeper that somebody with the right has made: what does not concern the alias is open.
foreach (['1', '0'] as $enabled) {
    setting(['enabled' => $enabled] + NAMED);
    same(by('editor', 'setKeeper', KEEPER_A, ['description' => 'x'] + NAMED), $enabled === '1' ? 'saved' : REFUSED, "saved as on, was '$enabled'");
    setting(['enabled' => $enabled] + NAMED);
    $off = ['enabled' => '0', 'description' => 'x'] + NAMED;
    same(by('editor', 'setKeeper', KEEPER_A, $off), 'saved', "saved as off, was '$enabled'");
    setting(['enabled' => $enabled] + NAMED);
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_POST = $_REQUEST = ['carpvipdhcp' => ['keepers' => ['keeper' => [KEEPER_B => ['carpVip' => '192.0.2.11'] + KEEPER]]]];
    same((new SettingsAs('editor'))->setAction()['result'], 'saved', "another keeper is added by the general set, was '$enabled'");
}
setting(['aliasName' => 'other'] + OFF);
same(by('editor', 'setKeeper', KEEPER_A, ['aliasName' => 'office']), REFUSED, 'a new name is judged when it is off too');

// The switch on the page enables a keeper that names it, and Apply would take the alias over.
setting(OFF);
same(by('firewaller', 'toggleKeeper', KEEPER_A), 'Enabled', 'may switch it on');
same(saved(KEEPER_A, 'enabled'), '1', 'and it is on');
setting(OFF);
$locked = [];
by('firewaller', 'toggleKeeper', KEEPER_A);
same($locked[0], true, 'judged with the configuration locked: a save by another is not undone');
setting(OFF);
$answer = by('editor', 'toggleKeeper', KEEPER_B . ',' . KEEPER_A, null, '1');
same(str_contains($answer, "'office'"), true, 'nor in a list: ' . $answer);
same(saved(KEEPER_A, 'enabled'), '0', 'and nothing of the list is switched');
foreach ([[], ['1']] as $enabled) {
    setting(OFF);
    $answer = by('editor', 'toggleKeeper', KEEPER_A, null, ...$enabled);
    same(str_contains($answer, "'office'"), true, 'may not switch it on: ' . $answer);
    same(saved(KEEPER_A, 'enabled'), '0', 'and it stays off');
}
setting(NAMED);
same(by('editor', 'toggleKeeper', KEEPER_A, null, '1'), 'Enabled', '"on" changes nothing when it is on');
setting(OFF);
same(by('editor', 'toggleKeeper', KEEPER_A, null, '0'), 'Disabled', '"off" is not, when it is off');
foreach ([[], ['0']] as $enabled) {
    setting(NAMED);
    same(by('editor', 'toggleKeeper', KEEPER_A, null, ...$enabled), 'Disabled', 'anybody may switch it off');
}
setting(OFF);
$_SERVER['REQUEST_METHOD'] = 'GET';
same((new SettingsAs('editor'))->toggleKeeperAction(KEEPER_A)['result'], 'failed', 'a GET is no switch');

finish();
