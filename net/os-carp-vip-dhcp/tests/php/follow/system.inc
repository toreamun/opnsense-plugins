<?php

// OPNsense's system.inc: loaded by the follow script when it reapplies the routing.
trace('load system.inc');

function system_routing_configure()
{
    trace('system_routing_configure');
    plugins_configure('monitor', false, [null]);   // OPNsense's own does this too
}
