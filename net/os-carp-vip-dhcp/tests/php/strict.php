<?php

/*
 * Required first by every PHP test: a warning or a deprecation fails the test, as it does
 * in the Python tests. A call silenced with @ stays silent.
 */

error_reporting(E_ALL);
set_error_handler(function ($level, $message, $file, $line) {
    if (error_reporting() & $level) {
        throw new ErrorException($message, 0, $level, $file, $line);
    }
    return true;
});
