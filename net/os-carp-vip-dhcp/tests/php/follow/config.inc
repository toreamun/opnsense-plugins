<?php

/*
 * Stands in for OPNsense's config.inc when test_follow_update.php runs the follow script:
 * the configuration of the case, and a trace of everything the script does to the system.
 * PHP lets a script define a function that disable_functions has taken away, so exec(),
 * sleep(), openlog() and syslog() are ours here.
 */

require __DIR__ . '/../strict.php';

$case = json_decode(getenv('FOLLOW_CASE'), true);
$config = $case['config'];
$saved = [$config];
$reloads = 0;

spl_autoload_register(function ($class) {
    require getenv('FOLLOW_DIR') . '/' . basename(str_replace('\\', '/', $class)) . '.php';
});

/** Note one step, and whether the follow lock is held while it runs. */
function trace($step)
{
    $lock = @fopen(getenv('FOLLOW_DIR') . '/carpvipdhcp-follow_update.lock', 'c');
    $held = $lock && !flock($lock, LOCK_EX | LOCK_NB);
    file_put_contents(getenv('FOLLOW_DIR') . '/trace', ($held ? 'locked: ' : 'free: ') . $step . "\n", FILE_APPEND);
}

/** The keeper.conf the template would write: a keeper without its VIP has no record. */
function render($config)
{
    $lines = '';
    foreach ($config['OPNsense']['CarpVipDhcp']['keepers']['keeper'] as $keeper) {
        foreach ($config['virtualip']['vip'] as $vip) {
            if ($vip['subnet'] === $keeper['carpVip']) {
                $gateway = $config['OPNsense']['Gateways']['gateway_item'][0]['gateway'];
                $lines .= "request={$vip['subnet']}|vipbits={$vip['subnet_bits']}|wangw=$gateway\n";
            }
        }
    }
    return $lines;
}

// Only when they are taken away: a syntax check of this file has PHP's own.
if (!function_exists('exec')) {
    function exec($command, &$output = null, &$status = null)
    {
        global $case, $saved, $reloads;
        trace($command);
        if (str_contains($command, 'template reload') && !($case['no_keeper_conf'] ?? false)) {
            // configd may still read the configuration from before the save.
            $stale = $reloads++ < ($case['stale_renders'] ?? 0);
            file_put_contents(getenv('FOLLOW_DIR') . '/keeper.conf', render($stale ? $saved[0] : end($saved)));
        }
        $status = 0;
        foreach ($case['fails'] ?? [] as $part => $code) {
            if (str_contains($command, $part)) {
                $output[] = 'first line';
                $output[] = 'second line';
                $status = $code;
            }
        }
        return '';
    }

    function sleep($seconds)
    {
        trace("sleep $seconds");
        return 0;
    }

    function openlog($prefix, $flags, $facility)
    {
        global $ident;
        $ident = $prefix;
        return true;
    }

    function syslog($level, $message)
    {
        global $ident;
        $names = [LOG_ERR => 'error', LOG_WARNING => 'warning', LOG_NOTICE => 'notice'];
        trace("log $ident {$names[$level]}: $message");
        return true;
    }
}

function write_config($description)
{
    global $config, $saved;
    $saved[] = $config;
    trace("write_config $description");
}

function get_real_interface($interface)
{
    global $case;
    return $case['devices'][$interface] ?? '';
}

function plugins_configure($hook, $verbose = false, $args = [])
{
    global $case;
    if ($case['hooks_rename_log'] ?? false) {
        openlog('unbound', LOG_ODELAY, LOG_DAEMON);
    }
    trace("hooks $hook " . json_encode($args) . ($verbose ? ' verbose' : ''));
}

register_shutdown_function(function () {
    global $config;
    trace('end');
    file_put_contents(getenv('FOLLOW_DIR') . '/config.json', json_encode($config));
});
