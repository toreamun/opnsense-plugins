<?php

/*
 * Runs follow_update.php as shipped, with every command and OPNsense function it calls
 * replaced by one that only notes the call (follow/config.inc). Each case pins what the script
 * does to the system: the calls, their order, the lock, the log and the exit code. Plain php:
 *     php net/os-carp-vip-dhcp/tests/php/test_follow_update.php
 */

require __DIR__ . '/strict.php';

const OLD = '192.0.2.10';
const NEW_IP = '198.51.100.20';
const OLD_GW = '192.0.2.1';
const NEW_GW = '198.51.100.1';

$dir = sys_get_temp_dir() . '/carpvipdhcp-follow-' . getmypid();
mkdir($dir);
register_shutdown_function(function () use ($dir) {
    array_map('unlink', glob("$dir/*"));
    rmdir($dir);
});

// The script and its classes as shipped, but for the directories of their files.
$src = __DIR__ . '/../../src/opnsense';
$shipped = array_merge(
    ["$src/scripts/OPNsense/CarpVipDhcp/follow_update.php"],
    glob("$src/mvc/app/models/OPNsense/CarpVipDhcp/*.php")
);
foreach ($shipped as $file) {
    $code = str_replace(["'/var/run", "'/usr/local/etc/carpvipdhcp", "'/conf"], "'$dir", file_get_contents($file));
    file_put_contents("$dir/" . basename($file), $code);
}

/** A configuration with one keeper, its CARP VIP on the WAN and the WAN gateway. */
function config($vip = OLD, $keeper = OLD, $gateway = OLD_GW, $bits = '24')
{
    return [
        'virtualip' => ['vip' => [
            ['mode' => 'carp', 'interface' => 'wan', 'subnet' => $vip, 'subnet_bits' => $bits],
        ]],
        'OPNsense' => [
            'CarpVipDhcp' => ['keepers' => ['keeper' => [['carpVip' => $keeper]]]],
            'Gateways' => ['gateway_item' => [
                ['interface' => 'wan', 'ipprotocol' => 'inet', 'gateway' => $gateway, 'monitor' => $gateway],
            ]],
        ],
    ];
}

/** Run the script. Returns [exit code, what it did, its output, the VIP, prefix, keeper and gateway after]. */
function follow($arguments, $case = [])
{
    global $dir;
    $case += ['config' => config(), 'devices' => ['wan' => 'vtnet0']];
    foreach (['trace', 'keeper.conf', 'config.json'] as $file) {
        @unlink("$dir/$file");
    }
    if ($case['no_lock_file'] ?? false) {
        @unlink("$dir/carpvipdhcp-follow_update.lock");
        mkdir("$dir/carpvipdhcp-follow_update.lock");
    }
    $command = [
        PHP_BINARY, '-d', 'disable_functions=exec,sleep,openlog,syslog,system,shell_exec,passthru,popen,proc_open', '-d', 'include_path=' . __DIR__ . '/follow',
        '-d', 'display_errors=stderr', "$dir/follow_update.php", ...$arguments,
    ];
    $environment = ['FOLLOW_CASE' => json_encode($case), 'FOLLOW_DIR' => $dir];
    $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $environment);
    $output = trim(stream_get_contents($pipes[1]));
    $errors = stream_get_contents($pipes[2]);
    $status = proc_close($process);
    if ($case['no_lock_file'] ?? false) {
        rmdir("$dir/carpvipdhcp-follow_update.lock");
    }

    $trace = file("$dir/trace", FILE_IGNORE_NEW_LINES);
    // The lock is kept to the end of the script, unless it was given up for the keeper.
    $end = array_pop($trace);
    same($end, strtok(end($trace) ?: 'free:', ' ') . ' end', 'the lock at the end of: ' . implode(' ', $arguments));
    // What is logged as a report is on stderr too, for whoever runs the script by hand.
    $reports = array_filter(explode("\n", $errors));
    $logged = preg_grep('/ log carpvipdhcp \w+: (?!(running )?newwanip hooks)/', $trace);   // those two: the log only
    same(count($reports), count($logged), 'as many lines on stderr as reports in the log');
    foreach ($reports as $line) {
        same(count(preg_grep('/ log carpvipdhcp \w+: ' . preg_quote($line, '/') . '$/', $trace)) > 0, true, "on stderr: $line");
    }
    $after = json_decode((string)@file_get_contents("$dir/config.json"), true);
    return [$status, $trace, $output, [
        $after['virtualip']['vip'][0]['subnet'] ?? null,
        (string)($after['virtualip']['vip'][0]['subnet_bits'] ?? ''),
        $after['OPNsense']['CarpVipDhcp']['keepers']['keeper'][0]['carpVip'] ?? null,
        $after['OPNsense']['Gateways']['gateway_item'][0]['gateway'],
        $after['OPNsense']['Gateways']['gateway_item'][0]['monitor'],
    ]];
}

// The steps, as the trace names them.
const SAVE = 'locked: write_config carpvipdhcp: follow ISP address ' . OLD . ' -> ' . NEW_IP;
const VIPS = 'locked: /usr/local/opnsense/scripts/interfaces/reconfigure_vips.php 2>&1';
const UNALIAS = "locked: /sbin/ifconfig 'vtnet0' -alias '" . OLD . "' 2>&1";
const ROUTING = [   // for this interface and IPv4 only: another WAN is left alone
    'locked: load system.inc', 'locked: system_routing_configure [false,["wan"],true,"inet"]', 'locked: hooks monitor [["wan"]]',
];
const RENDER = 'locked: /usr/local/sbin/configctl template reload OPNsense/CarpVipDhcp 2>&1';
const WAIT = 'locked: sleep 1';
const STOP = "locked: /usr/local/etc/rc.d/carpvipdhcp stop '192_0_2_10' 2>&1";
const START = "locked: /usr/local/etc/rc.d/carpvipdhcp start '198_51_100_20' 2>&1";
const START_SAME = "locked: /usr/local/etc/rc.d/carpvipdhcp start '192_0_2_10' 2>&1";
// The tunnels (GRE, GIF) from the VIP keep the old address until they are set up again.
const TUNNELS = ['locked: link_interface_to_gre ["wan",true,4]', 'locked: link_interface_to_gif ["wan",true,4]'];
const ALIASES = 'locked: /usr/local/opnsense/scripts/OPNsense/CarpVipDhcp/manage_alias.php 2>&1';
const RELOAD = 'free: /usr/local/sbin/configctl filter reload 2>&1';
// OPNsense fills the alias tables in the background, so a connection could come back with the old address.
const TABLE = "free: /sbin/pfctl -t 'wan_vip' -T test '" . OLD . "' 2>&1";
const TABLE_WAIT = ['free: /usr/local/sbin/configctl filter refresh_aliases 2>&1', 'free: sleep 1'];
// The connections of an address, and of a gateway, that is no more.
const DROP_ADDRESS = [
    "free: /sbin/pfctl -k 0.0.0.0/0 -k '" . OLD . "' 2>&1",
    "free: /sbin/pfctl -k '" . OLD . "' 2>&1",
];
const DROP_GATEWAY = "free: /sbin/pfctl -k gateway -k '" . OLD_GW . "' 2>&1";
const HOOKS = [
    'free: log carpvipdhcp notice: running newwanip hooks for wan after follow ' . OLD . ' -> ' . NEW_IP,
    'free: hooks newwanip [["wan"],"inet"]',
    'free: log carpvipdhcp notice: newwanip hooks for wan completed',
];
const MOVED = 'updated CARP VIP ' . OLD . ' -> ' . NEW_IP;
const LOG = 'log carpvipdhcp ';

// The address alone. The kernel takes the default route away with the old address, so the routes
// are set again also when the gateway is the same. The lock is held until the alias sync has saved the configuration too.
$addressOnly = [
    SAVE, VIPS, UNALIAS, ...ROUTING, RENDER, STOP, START, ...TUNNELS, ALIASES, RELOAD, ...DROP_ADDRESS, ...HOOKS,
];
$movedConfig = [NEW_IP, '24', NEW_IP, OLD_GW, OLD_GW];
same(follow([OLD, NEW_IP]), [0, $addressOnly, MOVED, $movedConfig], 'the address');
same(follow([OLD, NEW_IP, '-', '-', '-']), [0, $addressOnly, MOVED, $movedConfig], 'the daemon marks the rest unchanged');
same(follow([OLD, NEW_IP, '', '', '']), [0, $addressOnly, MOVED, $movedConfig], 'configd pads with empty arguments');

// Another subnet: the gateway, its monitor and the prefix too.
$everything = [OLD, NEW_IP, OLD_GW, NEW_GW, '21'];
$allSteps = [
    SAVE, VIPS, UNALIAS, ...ROUTING, RENDER, STOP, START, ...TUNNELS, ALIASES, RELOAD, ...DROP_ADDRESS, DROP_GATEWAY,
    ...HOOKS,
];
$allMoved = [NEW_IP, '21', NEW_IP, NEW_GW, NEW_GW];
same(
    follow($everything),
    [0, $allSteps, MOVED . ' (prefix /21) and WAN gateway ' . OLD_GW . ' -> ' . NEW_GW, $allMoved],
    'address, gateway and prefix'
);

// The same address with a new prefix or gateway: no alias to remove, and no newwanip hooks.
$saveSame = 'locked: write_config carpvipdhcp: follow ISP address ' . OLD . ' -> ' . OLD;
$same = 'updated CARP VIP ' . OLD . ' -> ' . OLD;
same(
    follow([OLD, OLD, '-', '-', '21']),
    [0, [$saveSame, VIPS, ...ROUTING, RENDER, STOP, START_SAME, ALIASES, RELOAD], "$same (prefix /21)",
        [OLD, '21', OLD, OLD_GW, OLD_GW]],
    'the prefix alone'
);
same(
    follow([OLD, OLD, OLD_GW, NEW_GW, '-']),
    [
        0,
        [$saveSame, VIPS, ...ROUTING, RENDER, STOP, START_SAME, ALIASES, RELOAD, DROP_GATEWAY],
        "$same and WAN gateway " . OLD_GW . ' -> ' . NEW_GW,
        [OLD, '24', OLD, NEW_GW, NEW_GW],
    ],
    'the gateway alone'
);

// A retry, or HA sync that got there first: nothing to save, all of the rest again.
$again = 'locked: ' . LOG . 'notice: already at ' . NEW_IP . '; re-applying derived state (idempotent retry)';
same(
    follow($everything, ['config' => config(NEW_IP, NEW_IP, NEW_GW, '21')]),
    [0, [$again, ...array_slice($allSteps, 1)], MOVED, $allMoved],
    'all of it done before'
);
same(
    follow([OLD, OLD, '-', '-', '24']),
    [
        0,
        [str_replace(NEW_IP, OLD, $again), VIPS, ...ROUTING, RENDER, STOP, START_SAME, ALIASES, RELOAD],
        $same,
        [OLD, '24', OLD, OLD_GW, OLD_GW],
    ],
    'only a prefix, and it is there'
);
same(
    follow($everything, ['config' => config(NEW_IP, NEW_IP, OLD_GW, '21')]),
    [0, $allSteps, MOVED . ' and WAN gateway ' . OLD_GW . ' -> ' . NEW_GW, $allMoved],
    'only the gateway was left'
);
same(
    follow($everything, ['config' => config(NEW_IP, NEW_IP, NEW_GW)]),
    [0, $allSteps, MOVED . ' (prefix /21)', $allMoved],
    'only the prefix was left'
);

// Nothing to do.
same(follow([OLD, OLD]), [0, [], '', [OLD, '24', OLD, OLD_GW, OLD_GW]], 'nothing asked for');
$unknown = config('203.0.113.5', '203.0.113.5');
same(
    follow([OLD, NEW_IP], ['config' => $unknown]),
    [
        0, ['locked: ' . LOG . 'warning: no keeper with address ' . OLD . '; nothing is changed'], '',
        ['203.0.113.5', '24', '203.0.113.5', OLD_GW, OLD_GW],
    ],
    'an address nothing has'
);
same(
    follow([OLD, NEW_IP], ['another_run' => 99]),
    [
        0, [...array_fill(0, 60, WAIT), 'locked: ' . LOG . 'warning: another follow_update is still running; skipping'], '',
        [OLD, '24', OLD, OLD_GW, OLD_GW],
    ],
    'another run keeps the lock'
);
// Two keepers that get a new address at once. The other one saves while this one waits, and must not be undone.
$two = config();
$two['virtualip']['vip'][] = ['mode' => 'carp', 'interface' => 'opt1', 'subnet' => '203.0.113.5', 'subnet_bits' => '24'];
$two['OPNsense']['CarpVipDhcp']['keepers']['keeper'][] = ['carpVip' => '203.0.113.5'];
$otherDone = $two;
$otherDone['virtualip']['vip'][1]['subnet'] = '203.0.113.77';
$otherDone['OPNsense']['CarpVipDhcp']['keepers']['keeper'][1]['carpVip'] = '203.0.113.77';
same(
    follow([OLD, NEW_IP], ['config' => $two, 'saved_meanwhile' => $otherDone, 'another_run' => 3]),
    [0, [WAIT, WAIT, WAIT, ...$addressOnly], MOVED, $movedConfig],
    'waits for the run of another keeper'
);
$after = json_decode(file_get_contents("$dir/config.json"), true);
same(
    [$after['virtualip']['vip'][1]['subnet'], $after['OPNsense']['CarpVipDhcp']['keepers']['keeper'][1]['carpVip']],
    ['203.0.113.77', '203.0.113.77'],
    'what the other run saved is still there'
);

// The tunnels that are on the VIP, and the interfaces made of them.
foreach (
    [
        '["gre0"]' => ['gre' => ['gre0']],
        '["gif0","gif1"]' => ['gif' => ['gif0', 'gif1']],
        '["gre0","gif0"]' => ['gre' => ['gre0'], 'gif' => ['gif0']],
    ] as $devices => $tunnels
) {
    $steps = $addressOnly;
    // OPNsense sets a route to the far end of a GIF, over a static one of the user's: so the routes once more.
    $again = ["locked: interfaces_restart_by_device [false,$devices]", ...array_slice(ROUTING, 1)];
    array_splice($steps, array_search(ALIASES, $steps), 0, $again);
    same(
        follow([OLD, NEW_IP], ['tunnels' => $tunnels]),
        [0, $steps, MOVED, $movedConfig],
        "the interfaces of the tunnels $devices are set up again"
    );
}

same(
    follow([OLD, NEW_IP], ['no_lock_file' => true]),
    [1, ['free: ' . LOG . 'error: the lock file ' . "$dir/carpvipdhcp-follow_update.lock could not be opened; nothing is changed"],
        '', [OLD, '24', OLD, OLD_GW, OLD_GW]],
    'a lock that cannot be opened is no other run'
);
same(
    follow([OLD, NEW_IP], ['hooks_rename_log' => true]),
    [0, $addressOnly, MOVED, $movedConfig],
    'a hook that opens the log under its own name does not take our last line'
);

// Only the address of a keeper follows the ISP.
$notOurs = 'locked: ' . LOG . 'warning: no keeper with address ' . OLD . '; nothing is changed';
$left = [OLD, '24', '203.0.113.5', OLD_GW, OLD_GW];
same(follow($everything, ['config' => config(keeper: '203.0.113.5')]), [0, [$notOurs], '', $left], 'a CARP VIP no keeper has');
$noKeepers = config();
$noKeepers['OPNsense']['CarpVipDhcp']['keepers'] = '';
same(array_slice(follow($everything, ['config' => $noKeepers]), 0, 3), [0, [$notOurs], ''], 'no keepers at all');
$single = config();
$single['OPNsense']['CarpVipDhcp']['keepers']['keeper'] = $single['OPNsense']['CarpVipDhcp']['keepers']['keeper'][0];
same(
    follow([OLD, NEW_IP], ['config' => $single]),
    [0, $addressOnly, MOVED, $movedConfig],
    'a single keeper that is not in a list'
);
same(
    follow($everything, ['config' => config(keeper: NEW_IP)]),
    [0, $allSteps, MOVED . ' (prefix /21) and WAN gateway ' . OLD_GW . ' -> ' . NEW_GW, $allMoved],
    'HA sync brought the keeper but not its VIP'
);
$both = config(keeper: NEW_IP);
$both['virtualip']['vip'][] = ['mode' => 'carp', 'interface' => 'opt1', 'subnet' => NEW_IP, 'subnet_bits' => '21'];
same(
    follow($everything, ['config' => $both]),
    [0, [$notOurs], '', [OLD, '24', NEW_IP, OLD_GW, OLD_GW]],
    'the keeper and its VIP are moved: a VIP that has the old address is another'
);

// Arguments that are refused, before anything is touched.
foreach (
    [
        'usage: follow_update.php <old_ip> <new_ip>' => [OLD],
        'invalid IPv4 argument: x' => ['x', NEW_IP],
        'invalid IPv4 argument: 2001:db8::1' => [OLD, '2001:db8::1'],
        'invalid gateway argument: (missing)' => [OLD, NEW_IP, OLD_GW],
        'invalid gateway argument: (missing) ' => [OLD, NEW_IP, '-', NEW_GW],
        'invalid gateway argument: nogw' => [OLD, NEW_IP, OLD_GW, 'nogw'],
        'invalid gateway argument: oldgw' => [OLD, NEW_IP, 'oldgw', NEW_GW],
        'invalid prefix bits: 0' => [OLD, NEW_IP, '-', '-', '0'],
        'invalid prefix bits: 33' => [OLD, NEW_IP, '-', '-', '33'],
        'invalid prefix bits: 024' => [OLD, NEW_IP, '-', '-', '024'],
        'invalid prefix bits: 24x' => [OLD, NEW_IP, '-', '-', '24x'],
    ] as $message => $arguments
) {
    same(
        follow($arguments),
        [1, ['free: ' . LOG . 'error: ' . trim($message)], '', [OLD, '24', OLD, OLD_GW, OLD_GW]],
        $message
    );
}
foreach (['1', '32'] as $bits) {
    same(follow([OLD, NEW_IP, '-', '-', $bits])[0], 0, "a prefix of $bits");
}

// A gateway the configuration does not have.
$noGateway = 'locked: ' . LOG . 'warning: warning: no enabled IPv4 gateway on wan with address ' . OLD_GW . ' to repoint';
$other = config(gateway: '192.0.2.254');
same(
    follow([OLD, OLD, OLD_GW, NEW_GW, '-'], ['config' => $other]),
    [1, [$noGateway], '', [OLD, '24', OLD, '192.0.2.254', '192.0.2.254']],
    'nothing else to do: no restart, or the keeper asks again for ever'
);
same(
    follow([OLD, OLD, OLD_GW, NEW_GW, '21'], ['config' => $other]),
    [
        0, [$noGateway, $saveSame, VIPS, ...ROUTING, RENDER, STOP, START_SAME, ALIASES, RELOAD], "$same (prefix /21)",
        [OLD, '21', OLD, '192.0.2.254', '192.0.2.254'],
    ],
    'the prefix still follows'
);
same(
    follow([OLD, NEW_IP, OLD_GW, NEW_GW, '-'], ['config' => $other]),
    [0, [$noGateway, ...$addressOnly], MOVED, [NEW_IP, '24', NEW_IP, '192.0.2.254', '192.0.2.254']],
    'the address still follows'
);

// A keeper whose VIP is gone is never rendered: said, saved, and not restarted.
$neverRendered = fn($fields) => [
    ...array_merge(...array_fill(0, 10, [RENDER, WAIT])),
    'locked: ' . LOG . "error: keeper.conf never reflected $fields after reload; not restarting",
];
same(
    follow([OLD, NEW_IP], ['config' => config(vip: '203.0.113.5')]),
    [
        1,
        [
            'locked: ' . LOG . 'warning: warning: keeper referenced ' . OLD . ' but no CARP VIP has that subnet',
            SAVE, VIPS, ...$neverRendered('request=' . NEW_IP),
        ],
        '',
        ['203.0.113.5', '24', NEW_IP, OLD_GW, OLD_GW],
    ],
    'a keeper without its VIP'
);

// configd renders the old configuration for a moment after the save.
$waited = $allSteps;
array_splice($waited, array_search(RENDER, $waited), 1, [RENDER, WAIT, RENDER, WAIT, RENDER]);
same(follow($everything, ['stale_renders' => 2])[1], $waited, 'waits for the new keeper.conf');
same(follow($everything, ['stale_renders' => 9])[0], 0, 'the tenth render is in time');
foreach (
    [
        'request=' . NEW_IP => [OLD, NEW_IP],
        'request=' . OLD . ' vipbits=21' => [OLD, OLD, '-', '-', '21'],
        'request=' . OLD => [OLD, OLD, OLD_GW, NEW_GW, '-'],
    ] as $fields => $arguments
) {
    [$status, $trace, $output] = follow($arguments, ['stale_renders' => 10]);
    same([$status, $output], [1, ''], "$fields never rendered: fails");
    same(array_slice($trace, -21), $neverRendered($fields), "$fields never rendered: no restart");
}
same(
    array_slice(follow([OLD, NEW_IP], ['no_keeper_conf' => true])[1], -21),
    $neverRendered('request=' . NEW_IP),
    'no keeper.conf at all'
);

// What fails, and whether the rest is still done.
$report = fn($level, $what, $status) => LOG . "$level: $what failed (rc=$status): first line | second line";
same(
    array_slice(follow($everything, ['fails' => ['reconfigure_vips' => 3]]), 0, 3),
    [1, [SAVE, VIPS, 'locked: ' . $report('error', 'reconfigure_vips', 3)], ''],
    'no VIP: no restart, or the keeper would hold an address CARP does not have'
);
foreach (
    [
        'carpvipdhcp stop' => [STOP, 'warning', 'keeper stop', 0],
        'manage_alias' => [ALIASES, 'warning', 'manage_alias', 0],
    ] as $command => [$step, $level, $name, $status]
) {
    $steps = $addressOnly;
    array_splice($steps, array_search($step, $steps) + 1, 0, ['locked: ' . $report($level, $name, 4)]);
    same(
        follow([OLD, NEW_IP], ['fails' => [$command => 4]]),
        [$status, $steps, MOVED, $movedConfig],
        "$name failed: the follow is finished"
    );
}
$withAlias = config();
$withAlias['OPNsense']['CarpVipDhcp']['keepers']['keeper'][0] += ['enabled' => '1', 'aliasName' => 'wan_vip'];
foreach (
    [
        'the table is refreshed already' => [0, [TABLE]],
        'at the third look' => [2, [TABLE, ...TABLE_WAIT, TABLE, ...TABLE_WAIT, TABLE]],
        'at the last look' => [10, [...array_merge(...array_fill(0, 10, [TABLE, ...TABLE_WAIT])), TABLE]],
        'never: the follow says so and goes on' => [99, [
            ...array_merge(...array_fill(0, 10, [TABLE, ...TABLE_WAIT])),
            TABLE,
            'free: ' . LOG . 'warning: the alias wan_vip still has ' . OLD
                . '; a connection that is open now may keep the old address',
        ]],
    ] as $message => [$stale, $looks]
) {
    $steps = $addressOnly;
    array_splice($steps, array_search(RELOAD, $steps) + 1, 0, $looks);
    same(
        follow([OLD, NEW_IP], ['config' => $withAlias, 'stale_tables' => $stale]),
        [0, $steps, MOVED, $movedConfig],
        "waits for the synced alias before it drops connections: $message"
    );
}
same(
    preg_grep('/pfctl -t/', follow([OLD, OLD, OLD_GW, NEW_GW, '-'], ['config' => $withAlias])[1]),
    [],
    'the address is the same, and so is the table'
);
// No keeper renews the lease until one has started, and nothing else starts it: the start is tried
// again for two minutes. That is after what the traffic needs, and without the lock, so another run
// does not wait for it, but before the hooks: one of them may hang.
$failed = $report('error', 'keeper start', 4);
$again = ['free: sleep 5', str_replace('locked', 'free', START)];
$stepsWith = function ($retries) use ($addressOnly, $failed) {
    $steps = $addressOnly;
    array_splice($steps, array_search(HOOKS[0], $steps), 0, $retries);
    array_splice($steps, array_search(START, $steps) + 1, 0, ["locked: $failed"]);
    return $steps;
};
same(
    follow([OLD, NEW_IP], ['fails' => ['carpvipdhcp start' => 4], 'fails_once' => true]),
    [0, $stepsWith($again), MOVED, $movedConfig],
    'the keeper started at the second try'
);
same(
    follow([OLD, NEW_IP], ['fails' => ['carpvipdhcp start' => 4]]),
    [1, $stepsWith(array_merge(...array_fill(0, 24, [...$again, "free: $failed"]))), MOVED, $movedConfig],
    'the keeper never started: the rest of the follow is finished'
);
// configctl ends with 0 also when the action failed.
$steps = $addressOnly;
array_splice($steps, array_search(RELOAD, $steps) + 1, 0, ['free: ' . LOG . 'error: filter reload failed: Error (1)']);
same(
    follow([OLD, NEW_IP], ['reload_answer' => 'Error (1)']),
    [0, $steps, MOVED, $movedConfig],
    'a filter reload that configd says failed'
);
// OPNsense says -1 for a file it cannot lock and false for a user who may not. It does not notice a
// file it may not write, nor a full disk: the first leaves the old file, the other a cut one.
foreach ([['save_answer' => -1], ['save_answer' => false], ['file' => 'old'], ['file' => 'cut'], ['file' => 'gone']] as $case) {
    same(
        array_slice(follow($everything, $case), 0, 3),
        [1, [SAVE, 'locked: ' . LOG . 'error: the change was not saved; nothing is moved'], ''],
        'nothing is moved when the save failed'
    );
}
same(
    follow([OLD, NEW_IP], ['file' => 'of the GUI']),
    [0, $addressOnly, MOVED, $movedConfig],
    'the GUI saved right after us'
);
same(
    follow([OLD, NEW_IP], ['file' => 'being written']),
    [0, $addressOnly, MOVED, $movedConfig],
    'the GUI is saving while we look at what we saved'
);
same(
    follow([OLD, NEW_IP], ['fails' => ['ifconfig' => 1, 'template reload' => 1, 'pfctl' => 1]]),
    [0, $addressOnly, MOVED, $movedConfig],
    'an alias that is already gone, and a reload judged by its result'
);

same(follow([OLD, NEW_IP], ['devices' => []])[1], array_values(array_diff($addressOnly, [UNALIAS])), 'no device: no alias to remove');

// A VIP that names no interface: the address follows, what needs the interface is left out.
$noInterface = config();
$noInterface['virtualip']['vip'][0]['interface'] = '';
same(
    follow($everything, ['config' => $noInterface])[1],
    [SAVE, VIPS, RENDER, STOP, START, ALIASES, RELOAD, ...DROP_ADDRESS],
    'a VIP without an interface'
);

finish();
