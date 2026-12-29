<?php

namespace OPNsense\Core;

/** OPNsense's own reads the file once, and again only when it is told to. */
final class Config
{
    private static ?Config $instance = null;
    /** @var array<string, mixed> */
    public array $array;

    private function __construct()
    {
        $this->array = $GLOBALS['case']['config'];
    }

    public static function getInstance(): self
    {
        return self::$instance ??= new self();
    }

    public function forceReload(): void
    {
        // The other run saves just before it is done.
        $isDone = !isset($GLOBALS['another']);
        $this->array = $isDone && isset($GLOBALS['case']['saved_meanwhile'])
            ? $GLOBALS['case']['saved_meanwhile'] : $GLOBALS['case']['config'];
    }
}
