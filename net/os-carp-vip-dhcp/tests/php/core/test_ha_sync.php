<?php

/*
 * What OPNsense's HA status page does with our keepers on the other node, on its own code with a
 * recorder for configd. The guide tells the user which button starts a keeper that is new on the
 * other node, and rests on the order of these steps. See core.php for how to run it.
 */

namespace OPNsense\Core {
    /** The other node: it knows the keeper of .10, and learns of the one of .11 by the sync. */
    class Backend
    {
        /** @var list<string> */
        public static array $calls = [];

        public function configdRun($event)
        {
            self::$calls[] = $event;
            $services = [['name' => 'carpvipdhcp', 'id' => '192_0_2_10']];
            if (in_array('system ha exec exec_sync', self::$calls, true)) {
                $services[] = ['name' => 'carpvipdhcp', 'id' => '192_0_2_11'];
            }
            return $event === 'system ha exec services' ? json_encode(['response' => $services]) : '{}';
        }

        public function configdpRun($event, $params = [])
        {
            self::$calls[] = $event . ' ' . implode(' ', $params);
            return '{}';
        }
    }
}

namespace {
    require __DIR__ . '/core.php';

    use OPNsense\Core\Api\HasyncStatusController;
    use OPNsense\Core\Backend;
    use OPNsense\Mvc\Request;

    class HasyncWithoutLogin extends HasyncStatusController
    {
        public function __construct()
        {
            $this->request = new Request();
        }
    }

    /** @return list<string> what configd was asked for, in order */
    function pressed($button, ...$arguments)
    {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        Backend::$calls = [];
        (new HasyncWithoutLogin())->{"{$button}Action"}(...$arguments);
        return Backend::$calls;
    }

    const COPIED = ['system ha exec exec_sync', 'system ha exec reload_templates'];

    same(
        pressed('restartAll'),
        ['system ha exec services', ...COPIED, 'system ha exec restart carpvipdhcp 192_0_2_10'],
        '"Synchronize and reconfigure all" does not start a keeper that is new there'
    );
    same(
        pressed('start', 'carpvipdhcp', '192_0_2_11'),
        [...COPIED, 'system ha exec start carpvipdhcp 192_0_2_11'],
        'after that sync the new keeper has a row of its own, and its start button starts it'
    );
    same(
        pressed('restart', 'carpvipdhcp', '192_0_2_11'),
        [...COPIED, 'system ha exec restart carpvipdhcp 192_0_2_11'],
        '"Synchronize and Restart" restarts the keeper it is pressed for'
    );
    finish();
}
