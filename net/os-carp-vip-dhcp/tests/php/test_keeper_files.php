<?php

/*
 * Tests for OPNsense\CarpVipDhcp\KeeperFiles: a keeper's id and run file names, from
 * the cases Python and the shell are held to as well (tests/keeper_files_cases.json,
 * tests/test_keeper_files.py). Plain php, no framework:
 *     php net/os-carp-vip-dhcp/tests/php/test_keeper_files.php
 */

require __DIR__ . '/strict.php';
require __DIR__ . '/../../src/opnsense/mvc/app/models/OPNsense/CarpVipDhcp/KeeperFiles.php';

use OPNsense\CarpVipDhcp\KeeperFiles;

$failures = 0;
$checks = 0;

function check($cond, $what)
{
    global $failures, $checks;
    $checks++;
    if (!$cond) {
        $failures++;
        echo "FAIL: $what\n";
    }
}

$spec = json_decode(file_get_contents(__DIR__ . '/../keeper_files_cases.json'), true);
check(KeeperFiles::RUN_DIR === $spec['run_dir'], 'the run directory');
check(count($spec['cases']) >= 5, 'the cases are there');
check(array_keys($spec['kinds']) === ['pid', 'child.pid', 'hb'], 'every kind is there');
foreach ($spec['cases'] as $case) {
    $id = KeeperFiles::keeperId($case['request']);
    check($id === $case['id'], "id of '{$case['request']}': got '{$id}'");
    foreach ($spec['kinds'] as $kind => $name) {
        $want = $spec['run_dir'] . '/' . str_replace('{id}', $case['id'], $name);
        $got = KeeperFiles::runFile($case['id'], $kind);
        check($got === $want, "{$kind} file of '{$case['request']}': got '{$got}'");
    }
}

echo "$checks checks, $failures failures\n";
exit($failures ? 1 : 0);
