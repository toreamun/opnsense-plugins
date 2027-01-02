<?php

namespace OPNsense\Core;

/** OPNsense's own reads the file once, and again when it is locked. */
final class Config
{
    private static ?Config $instance = null;
    /** @var array<string, mixed> */
    public array $array;
    public bool $isLocked = false;

    private function __construct()
    {
        $this->array = $GLOBALS['case']['config'];
    }

    public static function getInstance(): self
    {
        return self::$instance ??= new self();
    }

    public function lock(): self
    {
        // The other run saves just before it is done.
        $isDone = !isset($GLOBALS['another']);
        $this->array = $isDone && isset($GLOBALS['case']['saved_meanwhile'])
            ? $GLOBALS['case']['saved_meanwhile'] : $GLOBALS['case']['config'];
        $this->isLocked = true;
        return $this;
    }

    public function unlock(): self
    {
        $this->isLocked = false;
        return $this;
    }
}

namespace OPNsense\CarpVipDhcp;

/** A save by the GUI empties the file, and is done when the one who waits for the lock gets it. */
function flock($file, int $operation): bool
{
    if ($operation === LOCK_SH && ($GLOBALS['case']['file'] ?? '') === 'being written') {
        file_put_contents(
            getenv('FOLLOW_DIR') . '/config.xml',
            '<opnsense><revision><time>1767000001.5</time></revision></opnsense>'
        );
    }
    return \flock($file, $operation);
}
