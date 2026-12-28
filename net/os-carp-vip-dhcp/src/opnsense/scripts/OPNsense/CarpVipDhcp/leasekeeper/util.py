"""Pure helpers: MAC/IP/mask conversions, address classification, filesystem-safe
tokens, jitter, atomic writes and clock formatting -- plus one small stateful
utility, RateLimit, for throttling noisy log lines.

No project dependencies (stdlib only), so anything can import from here.
"""
import ipaddress
import os
import random
import re
import time
from collections.abc import Callable


MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_PID_DIGITS = re.compile(r"[0-9]{1,18}")    # a pidfile's content; longer is no pid (int() raises on 4300+)
_FS_UNSAFE = re.compile(r"[^A-Za-z0-9]")   # what a file name built from an address may not hold

# Shared sentinel: a unique object distinct from every real value AND from None,
# for the two places None is itself meaningful -- "argument not supplied" keyword
# defaults (an optional CARP-role probe result) and "no state recorded yet"
# markers. One canonical object so identity/equality checks agree across modules;
# policy / route / keeper import it rather than each minting their own.
UNSET = object()


class RateLimit:
    """Monotonic-time throttle for noisy, possibly attacker-driven log lines.
    take() returns (ok, suppressed): ok is True at most once per `interval`
    seconds, and suppressed is how many calls were dropped since the previous ok
    -- so a malformed-packet or spoof storm collapses to one line per interval
    that also reports how much it hid, instead of churning the log. Single-thread
    use only (the call sites are the capture/main threads that already own their
    logging); it holds no lock."""

    def __init__(self, interval):
        self._interval = interval
        self._deadline = 0.0   # monotonic; 0 => the first call is always allowed
        self._suppressed = 0

    def take(self):
        """(ok, suppressed): ok True at most once per interval; suppressed is 0
        while inside a window and, on the ok call, the count hidden since the
        previous ok."""
        now = time.monotonic()
        if now >= self._deadline:
            dropped, self._suppressed = self._suppressed, 0
            self._deadline = now + self._interval
            return True, dropped
        self._suppressed += 1
        return False, 0

    def emit(self, log_fn: Callable[..., object], fmt: str, *args: object, **kwargs: object) -> None:
        """Log `fmt % args` through log_fn at most once per interval, appending a
        "(+N more suppressed)" note when calls were dropped since the last emit --
        so the throttle and the suppressed-count wording live in one place instead
        of at each call site. Keyword arguments (exc_info) go on to log_fn."""
        ok, dropped = self.take()
        if ok:
            suffix = f" (+{dropped} more suppressed)" if dropped else ""
            log_fn(fmt + "%s", *args, suffix, **kwargs)

    def reset(self):
        """Start a fresh window: the next take() waits a full interval again. Used
        when another line has just conveyed the same state (an immediate INFO on a
        change), so the throttled periodic repeat should not fire right after it."""
        self._deadline = time.monotonic() + self._interval
        self._suppressed = 0


def is_bug(err):
    """True unless `err` is an OSError, the error a refused send, write or launch raises.
    A handler that catches everything so the keeper keeps running logs exc_info=is_bug(e):
    a failure the network or the system caused stays one line, anything else is a bug
    in the keeper and carries the traceback to find it by."""
    return not isinstance(err, OSError)


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def mask_to_bits(mask):
    """Dotted-quad subnet mask (DHCP option 1) -> prefix length, or None if absent
    or unparseable."""
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except (ValueError, TypeError):
        return None


def in_subnet(ip, subnet_member, bits):
    """True when `ip` lies in the IPv4 subnet `subnet_member`/`bits`; False for anything
    malformed. `subnet_member` is any address in the subnet."""
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(f"{subnet_member}/{bits}", strict=False)
    except ValueError:
        return False


def usable_gateway(router, address, bits):
    """True when `router` can be the gateway of `address`/`bits`: a sane host
    address that is not `address` itself, nor (below /31) the subnet's network or
    broadcast address. `bits` may be None (no mask known): then only the first two."""
    if not plausible_host_ipv4(router) or router == address:
        return False
    if not bits or bits >= 31:
        return True
    try:
        net = ipaddress.ip_network(f"{address}/{bits}", strict=False)
    except ValueError:
        return False
    return ipaddress.ip_address(router) not in (net.network_address, net.broadcast_address)


def plausible_host_ipv4(ip):
    """True for a plausible host IPv4 lease address (rejects 0.0.0.0, multicast,
    reserved, loopback and link-local) -- used to avoid rewriting the CARP VIP
    from a malformed or rogue ACK."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (addr.version == 4 and not addr.is_unspecified and not addr.is_multicast
            and not addr.is_reserved and not addr.is_loopback and not addr.is_link_local)


def plausible_next_hop_mac(mac, own_mac):
    """True when a frame can be sent to `mac` ("aa:bb:cc:dd:ee:ff"): a unicast address
    that is not zero and not `own_mac` (a router whose VRRP group has our VHID as its
    number has our MAC, and a frame to it would not leave the segment's switch)."""
    try:
        raw = mac_to_bytes(mac)
    except ValueError:
        return False
    return len(raw) == 6 and any(raw) and not raw[0] & 1 and raw != mac_to_bytes(own_mac)


def _is_non_public(ip):
    """True if the address is private (RFC 1918) or CGNAT (RFC 6598) -- i.e. not a
    globally routable public address (independent of the Python version's view of
    CGNAT)."""
    addr = ipaddress.ip_address(ip)
    return addr.is_private or addr in _CGNAT


def same_routability_class(a, b):
    """True if a and b are in the same routability class (both local-ish or both
    public). A follow that crosses classes (e.g. CGNAT -> a public IP) is almost
    certainly a spoofed/rogue ACK, not a legitimate reassignment."""
    try:
        return _is_non_public(a) == _is_non_public(b)
    except ValueError:
        return False


def fs_safe(s):
    """Filesystem-safe token: every character but A-Z, a-z and 0-9 becomes "_". The
    keeper id of the per-keeper files (keeperconf.keeper_id is this function)."""
    return _FS_UNSAFE.sub("_", s or "")


def new_xid():
    """A fresh random transaction id (nonzero 32-bit), drawn for each acquire (DORA or
    INIT-REBOOT) so replies to an earlier one cannot match; RENEW and REBIND keep the
    xid of the acquire that bound the lease."""
    return random.randint(1, 0xFFFFFFFF)


def jittered(base):
    """A retransmit/backoff delay with +/-25% uniform jitter (RFC 2131 4.1
    recommends a randomized backoff). Both HA nodes share the chaddr, so
    jittering the acquire and REBIND retransmit cadences keeps them from
    broadcasting in lockstep and colliding at the server. (The T1/T2 lease
    timers are deterministic and shared too, but jittering those is a
    lease-timing change, not a 4.1 retransmit concern, so they stay exact.)"""
    return base * random.uniform(0.75, 1.25)


def mac_to_bytes(mac: str) -> bytes:
    """Colon/dash-separated MAC string -> 6 raw bytes (BOOTP chaddr)."""
    return bytes.fromhex(mac.replace(":", "").replace("-", ""))


def read_pid(path):
    """The process id a pidfile records, or None when there is no regular file there
    (a FIFO would block the read) or it does not hold a positive decimal number --
    trailing newlines aside, as the shell's $(cat) drops them; the shell's
    carpvipdhcp_read_pid reads the same. 0 and below are no process: kill(0, ...)
    reaches our process group and kill(-1, ...) every process. Any other read
    failure raises OSError: a file we cannot read is no proof its process is gone,
    so each caller decides what that means."""
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace", newline="") as f:   # "\r" stays, as in the shell
        text = f.read().rstrip("\n")
    pid = int(text) if _PID_DIGITS.fullmatch(text) else 0
    return pid or None


def process_exists(pid):
    """True while process `pid` (from read_pid) exists, whoever owns it: kill(pid, 0)
    refused with EPERM still proves it does. The one liveness probe of the plugin's
    Python (tests/test_seams.py). It does not ask what the process is; the shell's
    carpvipdhcp_keeper_pid does."""
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except (OSError, OverflowError):
        return False
    return True


def atomic_write(path: str, content: str) -> None:
    """Write via tmp + rename so a crash mid-write cannot leave a partial file."""
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
    os.replace(tmp, path)


def clock_at(offset):
    """Local wall-clock HH:MM of a moment `offset` seconds from now, with the date
    when it is not today ("28 Dec 15:44"). Log lines state future moments
    (renew/rebind/lease expiry) as relative durations; the clock time saves the
    reader the mental arithmetic."""
    now = time.time()
    then = time.localtime(now + offset)
    is_today = then[:3] == time.localtime(now)[:3]
    return time.strftime("%H:%M" if is_today else "%d %b %H:%M", then)
