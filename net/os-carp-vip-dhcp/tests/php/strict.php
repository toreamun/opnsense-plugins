<?php

/*
 * Required first by every PHP test: a warning or a deprecation fails the test, as it does
 * in the Python tests. A call silenced with @ stays silent. A test makes its checks with
 * check() and same(), which print each failure, and ends with finish().
 */

error_reporting(E_ALL);
set_error_handler(function ($level, $message, $file, $line) {
    if (error_reporting() & $level) {
        throw new ErrorException($message, 0, $level, $file, $line);
    }
    return true;
});

// Stands in when PHP lacks the gettext extension.
if (!function_exists('gettext')) {
    function gettext(string $text): string
    {
        return $text;
    }
}

$checks = 0;
$failures = 0;

function check($cond, $what)
{
    global $checks, $failures;
    $checks++;
    if (!$cond) {
        $failures++;
        echo "FAIL: $what\n";
    }
}

/** Compares, and shows both values when they differ. */
function same($got, $want, $what)
{
    $shown = fn($value) => json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    check($got === $want, "$what\n  got  " . $shown($got) . "\n  want " . $shown($want));
}

/** Prints the count; the exit code says whether every check passed. */
function finish()
{
    global $checks, $failures;
    echo "$checks checks, $failures failures\n";
    exit($failures ? 1 : 0);
}
