<?php

// OPNsense's system.inc: loaded by the follow script when it reapplies the routing.
trace('load system.inc');

function system_routing_configure(...$args)
{
    trace('system_routing_configure ' . json_encode($args));
    plugins_configure('monitor', false, [$args[1] ?? null]);   // OPNsense's own does this too
}
