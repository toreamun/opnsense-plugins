<?php

/*
 * Runs manage_alias.php as shipped on OPNsense's own alias model: which firewall aliases it
 * makes, changes and leaves alone, when the filter is reloaded, and what it says. See core.php
 * for how to run it.
 */

require __DIR__ . '/core.php';

const OURS = 'Managed by os-carp-vip-dhcp (current CARP VIP address)';

function alias_xml($name, $type, $content, $description)
{
    return '<alias uuid="' . sprintf('%08x-1111-4111-8111-111111111111', crc32($name)) . '"><enabled>1</enabled>'
        . "<name>$name</name><type>$type</type><content>$content</content><description>$description</description></alias>";
}

/**
 * Run the script. Returns [exit code, output, messages, the aliases after as
 * name => [type, content, description], whether the filter was reloaded]. $savedLater are
 * aliases that somebody else saves once the script has loaded the configuration.
 */
function sync($keepers, $aliases = [], $reload = 'OK', $savedLater = [])
{
    global $scratch;
    $xml = '';
    foreach ($keepers as $i => $fields) {
        $xml .= keeper_xml([KEEPER_A, KEEPER_B][$i], $fields + ['enabled' => '1']);
    }
    $config = fn($aliases) => '<?xml version="1.0"?><opnsense><OPNsense><Firewall><Alias version="1.0.0"><aliases>'
        . implode('', $aliases) . '</aliases></Alias></Firewall><CarpVipDhcp version="1.5.0"><keepers>'
        . $xml . '</keepers></CarpVipDhcp></OPNsense></opnsense>';
    $result = "$scratch/alias.xml";
    @unlink("$result.reload");
    $script = __DIR__ . '/../../../src/opnsense/scripts/OPNsense/CarpVipDhcp/manage_alias.php';
    $process = proc_open(
        [PHP_BINARY, '-d', 'include_path=' . __DIR__ . '/alias', $script],
        [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
        null,
        ['ALIAS_CONFIG' => $config($aliases), 'ALIAS_RESULT' => $result, 'ALIAS_RELOAD' => $reload,
            'ALIAS_CONFIG_LATER' => $savedLater ? $config($savedLater) : '', 'ALIAS_TESTS' => __DIR__] + getenv()
    );
    $output = trim(stream_get_contents($pipes[1]));
    $messages = trim(stream_get_contents($pipes[2]));
    $status = proc_close($process);

    $read = function ($file) {
        $after = [];
        foreach (simplexml_load_file($file)->OPNsense->Firewall->Alias->aliases->alias ?? [] as $alias) {
            $after[(string)$alias->name] = [(string)$alias->type, (string)$alias->content, (string)$alias->description];
        }
        return $after;
    };
    $reloaded = file_exists("$result.reload");
    if ($reloaded) {
        same($read("$result.reload"), $read($result), 'the aliases are saved before the filter is reloaded');
    }
    return [$status, $output, $messages, $read($result), $reloaded];
}

$keeper = ['carpVip' => '192.0.2.10', 'aliasName' => 'wan_vip'];
$inPlace = ['wan_vip' => ['host', '192.0.2.10', OURS]];

same(sync([$keeper]), [0, 'alias created + reloaded', '', $inPlace, true], 'a new alias');
same(
    sync([$keeper], [alias_xml('wan_vip', 'host', '192.0.2.10', OURS)]),
    [0, '', '', $inPlace, false],
    'an alias in place: no reload'
);
same(
    sync([$keeper], [alias_xml('wan_vip', 'host', '192.0.2.99', OURS)]),
    [0, 'alias updated + reloaded', '', $inPlace, true],
    'the address has moved'
);
same(
    sync([$keeper], [alias_xml('wan_vip', 'network', '192.0.2.0/24', OURS)]),
    [0, 'alias updated + reloaded', '', $inPlace, true],
    'an alias of ours whose type was changed'
);

// An alias somebody else made: a Host alias is taken over, any other type is left alone.
same(
    sync([$keeper], [alias_xml('wan_vip', 'host', '192.0.2.10', 'for my NAT rule')]),
    [0, 'alias updated + reloaded', "alias sync: adopted pre-existing Host alias 'wan_vip'", $inPlace, true],
    'a Host alias made beforehand'
);
$network = ['network', '192.0.2.0/24', 'my networks'];
$untouched = "alias sync: alias 'wan_vip' exists as a 'network' alias (not Host) -- leaving it untouched";
same(
    sync([$keeper], [alias_xml('wan_vip', ...$network)]),
    [0, '', $untouched, ['wan_vip' => $network], false],
    'a Network alias'
);
same(
    sync([$keeper, ['carpVip' => '192.0.2.11', 'aliasName' => 'other_vip']], [alias_xml('wan_vip', ...$network)]),
    [
        0, 'alias created + reloaded', $untouched,
        ['wan_vip' => $network, 'other_vip' => ['host', '192.0.2.11', OURS]], true,
    ],
    'and the other keeper still gets its alias'
);
$both = [alias_xml('wan_vip', 'host', '192.0.2.99', 'mine'), alias_xml('other_vip', 'host', '192.0.2.99', OURS)];
same(
    sync([$keeper, ['carpVip' => '192.0.2.11', 'aliasName' => 'other_vip']], $both)[3],
    $inPlace + ['other_vip' => ['host', '192.0.2.11', OURS]],
    'one taken over and one updated'
);

// Somebody saves an alias in the GUI while the script runs.
$theirs = ['host', '198.51.100.7', 'saved meanwhile'];
same(
    sync([$keeper], [], 'OK', [alias_xml('theirs', ...$theirs)])[3],
    ['theirs' => $theirs] + $inPlace,
    'what was saved meanwhile is kept'
);

// Keepers without an alias to keep.
foreach (
    [
        'switched off' => ['enabled' => '0'] + $keeper,
        'no alias name' => ['aliasName' => ' '] + $keeper,
        'no address' => ['carpVip' => ''] + $keeper,
    ] as $what => $fields
) {
    same(sync([$fields]), [0, '', '', [], false], $what);
}

// What fails.
[$status, $output, $messages, $after, $reloaded] = sync([['aliasName' => 'not a name'] + $keeper]);
same([$status, $output, $after, $reloaded], [1, '', [], false], 'a name OPNsense refuses: nothing is saved');
same(str_starts_with($messages, 'alias sync: validation: aliases.alias.'), true, "and it is said: $messages");
same(
    sync([$keeper], [], 'Execute error'),
    [
        1, '',
        'alias sync: the alias is saved, but the filter reload failed (Execute error); '
        . 'pf may still use the old address until you apply on Firewall: Aliases',
        $inPlace, true,
    ],
    'the filter was not reloaded'
);

finish();
