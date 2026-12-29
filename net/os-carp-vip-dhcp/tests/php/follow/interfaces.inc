<?php

// OPNsense's interfaces.inc: get_real_interface() is in config.inc.

/** The tunnels whose local address is on the interface; with $update they are set up again. */
function link_interface_to_gre($interface, $update = false, $family = null)
{
    trace('link_interface_to_gre ' . json_encode(func_get_args()));
    return $GLOBALS['case']['tunnels']['gre'] ?? [];
}

function link_interface_to_gif($interface, $update = false, $family = null)
{
    trace('link_interface_to_gif ' . json_encode(func_get_args()));
    return $GLOBALS['case']['tunnels']['gif'] ?? [];
}

function interfaces_restart_by_device($verbose, $devices, $reconfigure = true)
{
    trace('interfaces_restart_by_device ' . json_encode(func_get_args()));
}
