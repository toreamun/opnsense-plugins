<?php

/*
 * Runs follow_update.php as shipped, with every command and OPNsense function it calls
 * replaced by one that only notes the call (follow/config.inc). Each case pins what the script
 * does to the system: the calls, their order, the lock, the log and the exit code. Plain php:
 *     php net/os-carp-vip-dhcp/tests/php/test_follow_update.php
 */

require __DIR__ . '/strict.php';

$checks = 0;
$failures = 0;

function same($got, $want, $what)
{
    global $checks, $failures;
    $checks++;
    if ($got !== $want) {
        $failures++;
        echo "FAIL: $what\n  got  " . json_encode($got, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)
            . "\n  want " . json_encode($want, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    }
}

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
    $code = str_replace(["'/var/run", "'/usr/local/etc/carpvipdhcp"], "'$dir", file_get_contents($file));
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
    $lock = null;
    if ($case['another_run'] ?? false) {
        $lock = fopen("$dir/carpvipdhcp-follow_update.lock", 'c');
        flock($lock, LOCK_EX);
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
const ROUTING = ['locked: load system.inc', 'locked: system_routing_configure', 'locked: hooks monitor [null]', 'locked: hooks monitor []'];
const RENDER = 'locked: /usr/local/sbin/configctl template reload OPNsense/CarpVipDhcp 2>&1';
const WAIT = 'locked: sleep 1';
const STOP = "free: /usr/local/etc/rc.d/carpvipdhcp stop '192_0_2_10' 2>&1";
const START = "free: /usr/local/etc/rc.d/carpvipdhcp start '198_51_100_20' 2>&1";
const START_SAME = "free: /usr/local/etc/rc.d/carpvipdhcp start '192_0_2_10' 2>&1";
const ALIASES = 'free: /usr/local/opnsense/scripts/OPNsense/CarpVipDhcp/manage_alias.php 2>&1';
const HOOKS = [
    'free: log carpvipdhcp notice: running newwanip hooks for wan after follow ' . OLD . ' -> ' . NEW_IP,
    'free: hooks newwanip [["wan"],"inet"]',
    'free: log carpvipdhcp notice: newwanip hooks for wan completed',
];
const MOVED = 'updated CARP VIP ' . OLD . ' -> ' . NEW_IP;
const LOG = 'log carpvipdhcp ';

// The address alone. The keeper starts without the lock, or it would hold it for its lifetime.
$addressOnly = [SAVE, VIPS, UNALIAS, RENDER, STOP, START, ALIASES, ...HOOKS];
$movedConfig = [NEW_IP, '24', NEW_IP, OLD_GW, OLD_GW];
same(follow([OLD, NEW_IP]), [0, $addressOnly, MOVED, $movedConfig], 'the address');
same(follow([OLD, NEW_IP, '-', '-', '-']), [0, $addressOnly, MOVED, $movedConfig], 'the daemon marks the rest unchanged');
same(follow([OLD, NEW_IP, '', '', '']), [0, $addressOnly, MOVED, $movedConfig], 'configd pads with empty arguments');

// Another subnet: the gateway, its monitor and the prefix too.
$everything = [OLD, NEW_IP, OLD_GW, NEW_GW, '21'];
$allSteps = [SAVE, VIPS, UNALIAS, ...ROUTING, RENDER, STOP, START, ALIASES, ...HOOKS];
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
    [0, [$saveSame, VIPS, RENDER, STOP, START_SAME, ALIASES], "$same (prefix /21)", [OLD, '21', OLD, OLD_GW, OLD_GW]],
    'the prefix alone'
);
same(
    follow([OLD, OLD, OLD_GW, NEW_GW, '-']),
    [
        0,
        [$saveSame, VIPS, ...ROUTING, RENDER, STOP, START_SAME, ALIASES],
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
        [str_replace(NEW_IP, OLD, $again), VIPS, RENDER, STOP, START_SAME, ALIASES],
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
    follow([OLD, NEW_IP], ['another_run' => true]),
    [0, ['locked: ' . LOG . 'warning: another follow_update is already running; skipping'], '', [OLD, '24', OLD, OLD_GW, OLD_GW]],
    'another run has the lock'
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
        0, [$noGateway, $saveSame, VIPS, RENDER, STOP, START_SAME, ALIASES], "$same (prefix /21)",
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
        'carpvipdhcp start' => [START, 'error', 'keeper start', 1],
        'manage_alias' => [ALIASES, 'warning', 'manage_alias', 0],
    ] as $command => [$step, $level, $name, $status]
) {
    $steps = $addressOnly;
    array_splice($steps, array_search($step, $steps) + 1, 0, ['free: ' . $report($level, $name, 4)]);
    same(
        follow([OLD, NEW_IP], ['fails' => [$command => 4]]),
        [$status, $steps, MOVED, $movedConfig],
        "$name failed: the follow is finished"
    );
}
same(
    follow([OLD, NEW_IP], ['fails' => ['ifconfig' => 1, 'template reload' => 1]]),
    [0, $addressOnly, MOVED, $movedConfig],
    'an alias that is already gone, and a reload judged by its result'
);

same(follow([OLD, NEW_IP], ['devices' => []])[1], array_values(array_diff($addressOnly, [UNALIAS])), 'no device: no alias to remove');
$byConfigd = $allSteps;
array_splice(
    $byConfigd,
    array_search(ROUTING[1], $byConfigd),
    2,
    ['locked: /usr/local/sbin/configctl interface routes configure 2>&1']
);
same(follow($everything, ['no_routing_function' => true])[1], $byConfigd, 'an OPNsense without system_routing_configure()');

// A VIP that names no interface: the address follows, what needs the interface is left out.
$noInterface = config();
$noInterface['virtualip']['vip'][0]['interface'] = '';
same(
    follow($everything, ['config' => $noInterface])[1],
    [SAVE, VIPS, RENDER, STOP, START, ALIASES],
    'a VIP without an interface'
);

echo "$checks checks, $failures failures\n";
exit($failures ? 1 : 0);
