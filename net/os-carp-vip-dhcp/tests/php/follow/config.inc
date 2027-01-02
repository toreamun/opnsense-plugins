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

require __DIR__ . '/core_config.php';

// Another keeper's follow that is running: it has the lock, and saves what 'saved_meanwhile' has before it is done.
if (isset($case['another_run'])) {
    $another = fopen(getenv('FOLLOW_DIR') . '/carpvipdhcp-follow_update.lock', 'ce');
    flock($another, LOCK_EX);
}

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

/** A program started now gets every open file that is not close-on-exec, and would hold the lock for its lifetime. */
function check_lock_is_not_inherited()
{
    foreach (glob('/proc/self/fd/*') as $file) {
        if (str_ends_with((string)@readlink($file), '/carpvipdhcp-follow_update.lock')) {
            preg_match('/^flags:\s*(\d+)/m', file_get_contents('/proc/self/fdinfo/' . basename($file)), $flags);
            if (!(octdec($flags[1]) & 02000000)) {
                trace('THE LOCK IS INHERITED');
            }
        }
    }
}

/** What the GUI saves while OPNsense's configuration is not locked, after we have read it, is lost. */
function check_configuration_is_locked($wanted)
{
    if (OPNsense\Core\Config::getInstance()->isLocked !== $wanted) {
        trace('THE CONFIGURATION IS ' . ($wanted ? 'NOT LOCKED' : 'LOCKED'));
    }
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
        check_lock_is_not_inherited();
        check_configuration_is_locked(false);   // the alias sync locks it, and would wait for us for ever
        trace($command);
        if (str_contains($command, 'template reload') && !($case['no_keeper_conf'] ?? false)) {
            // configd may still read the configuration from before the save.
            $stale = $reloads++ < ($case['stale_renders'] ?? 0);
            file_put_contents(getenv('FOLLOW_DIR') . '/keeper.conf', render($stale ? $saved[0] : end($saved)));
        }
        $status = 0;
        foreach ($case['fails'] ?? [] as $part => $code) {
            if (str_contains($command, $part)) {
                if ($case['fails_once'] ?? false) {
                    unset($case['fails'][$part]);
                }
                $output[] = 'first line';
                $output[] = 'second line';
                $status = $code;
            }
        }
        if (str_contains($command, '-T test')) {
            // pfctl: 0 when the table has the address, 2 when not.
            $status = ($case['stale_tables'] ?? 0) > 0 ? 0 : 2;
            $case['stale_tables'] = ($case['stale_tables'] ?? 0) - 1;
        }
        if ($status === 0 && str_contains($command, 'filter reload')) {
            $output = [$case['reload_answer'] ?? 'OK', '', ''];   // configctl ends with empty lines
        }
        return '';
    }

    function sleep($seconds)
    {
        global $case, $another;
        trace("sleep $seconds");
        if (isset($another) && --$case['another_run'] === 0) {
            fclose($another);
            $another = null;
        }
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

/** The configuration as OPNsense read it from the file last. */
function parse_config()
{
    return OPNsense\Core\Config::getInstance()->array + ['revision' => ['time' => '1766000000.5']];
}

function write_config($description)
{
    global $case, $config, $saved;
    check_configuration_is_locked(true);
    trace("write_config $description");
    if (isset($case['save_answer'])) {
        return $case['save_answer'];
    }
    $config['revision'] = ['time' => '1767000000.5'];
    $file = getenv('FOLLOW_DIR') . '/config.xml';
    @unlink($file);
    $texts = [
        'old' => '1766000000.5</time></revision></opnsense>',
        'of the GUI' => '1765000000.5</time></revision></opnsense>',   // and the clock was set back
        'cut' => '17670',
        'being written' => '',
    ];
    if (($case['file'] ?? '') !== 'gone') {
        $rest = $texts[$case['file'] ?? ''] ?? '1767000000.5</time></revision></opnsense>';
        file_put_contents($file, "<opnsense><revision><time>$rest");
    }
    $saved[] = $config;
    return $config;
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
