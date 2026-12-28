<?php

/*
 * What OPNsense's read-only user (the user-config-readonly privilege) may do on the plugin's
 * pages, with OPNsense's own access check and a configd that only notes what it is asked.
 * See core.php for how to run it.
 */

namespace OPNsense\Core {
    class Backend
    {
        public static $asked = [];
        public static $answers = [];

        public function configdRun($event, $detach = false, $timeout = 120, $connectTimeout = 10)
        {
            self::$asked[] = $event = str_replace("'", '', $event);
            return self::$answers[$event] ?? 'OK';
        }

        public function configdpRun($event, $params = [], $detach = false, $timeout = 120, $connectTimeout = 10)
        {
            return $this->configdRun($event . ' ' . implode(' ', $params));
        }
    }
}

namespace {
    require __DIR__ . '/core.php';

    use OPNsense\Base\UserException;
    use OPNsense\CarpVipDhcp\Api\DiagnosticsController;
    use OPNsense\CarpVipDhcp\Api\ServiceController;
    use OPNsense\Core\Backend;
    use OPNsense\Core\Config;
    use OPNsense\Mvc\Request;

    class DiagnosticsAs extends DiagnosticsController
    {
        public function __construct(private $user)
        {
            $this->request = new Request();
        }

        public function getUserName()
        {
            return $this->user;
        }
    }

    class ServiceAs extends ServiceController
    {
        public function __construct(private $user)
        {
            $this->request = new Request();
        }

        public function getUserName()
        {
            return $this->user;
        }
    }

    /** Returns [the answer, or 'denied', what configd was asked]. */
    function ask($method, $controller, $action, ...$arguments)
    {
        $_SERVER['REQUEST_METHOD'] = $method;
        Backend::$asked = [];
        try {
            $answer = $controller->{"{$action}Action"}(...$arguments);
        } catch (UserException $e) {
            $answer = str_contains($e->getMessage(), 'user-config-readonly') ? 'denied' : $e->getMessage();
        }
        return [$answer, Backend::$asked];
    }

    stored('1.5.0', keeper_xml(KEEPER_A, ['enabled' => '1', 'carpVip' => '192.0.2.10', 'clientIdentifier' => 'default']));
    $users = '<system><user><name>reader</name><uid>2001</uid><priv>user-config-readonly</priv></user>'
        . '<user><name>editor</name><uid>2002</uid><priv>page-user-carpvipdhcp</priv></user></system>';
    $config = file_get_contents("$scratch/config.xml");
    file_put_contents("$scratch/config.xml", str_replace('<opnsense>', "<opnsense>$users", $config));
    Config::getInstance()->forceReload();

    $clear = ['carpvipdhcp clear_log'];
    same(ask('POST', new DiagnosticsAs('editor'), 'clearLog'), [['status' => 'ok'], $clear], 'clear the logs');
    same(ask('POST', new DiagnosticsAs('reader'), 'clearLog'), ['denied', []], 'a reader does not clear the logs');
    same(ask('GET', new DiagnosticsAs('editor'), 'clearLog'), [['status' => 'failed'], []], 'not on a GET');

    // A failure in the backend is said, not shown as an empty or a cleared log.
    foreach (['Error (1)', ''] as $failed) {
        Backend::$answers = ['carpvipdhcp clear_log' => $failed];
        $answer = ask('POST', new DiagnosticsAs('editor'), 'clearLog')[0];
        same(is_string($answer) && str_contains($answer, 'could not be cleared'), true, "clear answered '$failed'");
        Backend::$answers = ['carpvipdhcp log' => $failed];
        $answer = ask('POST', new DiagnosticsAs('editor'), 'log')[0];
        same(is_string($answer) && str_contains($answer, 'could not be read'), true, "log answered '$failed'");
    }
    Backend::$answers = ['carpvipdhcp log' => '[]'];
    same(ask('POST', new DiagnosticsAs('editor'), 'log')[0]['rows'], [], 'a log without lines');
    Backend::$answers = [];

    // Apply writes the firewall aliases to config.xml.
    [$answer, $asked] = ask('POST', new ServiceAs('editor'), 'reconfigure');
    same([$answer, end($asked)], [['status' => 'ok'], 'carpvipdhcp sync_aliases'], 'Apply');
    same(ask('POST', new ServiceAs('reader'), 'reconfigure'), ['denied', []], 'a reader does not Apply');
    same(ask('GET', new ServiceAs('reader'), 'reconfigure'), [['status' => 'failed'], []], 'a GET changes nothing');

    // One keeper fails to start, which a later OPNsense answers with "failed"; the others run.
    Backend::$answers = ['carpvipdhcp start' => 'Execute error', 'carpvipdhcp nudge 192.0.2.10' => '{"status": "ok"}'];
    $asked = ask('POST', new ServiceAs('editor'), 'reconfigure')[1];
    same(in_array('carpvipdhcp start', $asked, true), true, 'the start was asked for');
    same(end($asked), 'carpvipdhcp sync_aliases', 'the aliases follow all the same');

    // As in OPNsense: what changes no configuration is open to a reader who has the page.
    same(
        ask('POST', new DiagnosticsAs('reader'), 'nudge', '192.0.2.10'),
        [['status' => 'ok'], ['carpvipdhcp nudge 192.0.2.10']],
        'a reader may send an ARP nudge'
    );

    finish();
}
