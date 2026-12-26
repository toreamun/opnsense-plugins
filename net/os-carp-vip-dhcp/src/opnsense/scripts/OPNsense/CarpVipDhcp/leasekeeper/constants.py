"""Protocol codes, timing tunables and the phase labels.

Only the stdlib enum import, so any module can depend on this one.
"""
from enum import IntEnum, StrEnum


# The daemon's single shared logger name; getLogger(LOGGER_NAME) in every
# module, so a mistyped literal cannot spawn a second handler-less logger.
LOGGER_NAME = "lease-keeper"


class MsgType(IntEnum):
    """DHCP message types (RFC 2131 option 53). One table serves the wire code,
    the readable name (logging, via mtype_name) and equality checks; codec's
    send-side code map derives its values from here too."""
    DISCOVER = 1
    OFFER = 2
    REQUEST = 3
    DECLINE = 4
    ACK = 5
    NAK = 6
    RELEASE = 7
    INFORM = 8


# Aliases for the types the code compares against by bare name.
OFFER, ACK, NAK = MsgType.OFFER, MsgType.ACK, MsgType.NAK


class SendMsgType(StrEnum):
    """The message types the keeper SENDS, as the lowercased-name strings the
    option list and codec's send map carry. Derived from MsgType so nothing is
    hand-duplicated; a member IS its string, so it flows through wire/codec
    unchanged while making the send-site values typo-proof instead of bare
    literals."""
    DISCOVER = MsgType.DISCOVER.name.lower()
    REQUEST = MsgType.REQUEST.name.lower()
    RELEASE = MsgType.RELEASE.name.lower()


class BootpOp(IntEnum):
    """BOOTP op field (RFC 951): client-to-server messages are REQUEST, the
    server's answers are REPLY. Distinct from the DHCP message type -- every
    DORA packet is a BOOTREQUEST whether it is a DISCOVER or a REQUEST, so a
    received frame must carry REPLY to be one of ours."""
    REQUEST = 1
    REPLY = 2


class ArpOp(IntEnum):
    """ARP operation codes (RFC 826): the nudge sends a REQUEST, and only a
    REPLY (is-at) counts as the gateway's reachability confirmation."""
    REQUEST = 1
    REPLY = 2


# The client-id (option 61) setting that means "hardware type 1 (Ethernet) + this
# keeper's chaddr" instead of a text identifier: the form FreeBSD dhclient sends when no
# client-id is configured (RFC 2132 section 9.14), so the ISP sees the same client a
# stock OPNsense WAN on the CARP virtual MAC would be. Matched case-insensitively.
# RFC 4361 asks for DUID-based identifiers instead of ones built from a MAC that is
# hard-wired to a NIC; the CARP virtual MAC is not hard-wired (it moves with the CARP
# role), and matching the stock client is the point of this form.
CLIENT_ID_MAC = "mac"
HTYPE_ETHERNET = 1    # RFC 1700 hardware type, the first byte of a type-1 client-id


class DhcpOptCode(IntEnum):
    """DHCP option codes (RFC 2132) for exactly the options the keeper sends or
    reads, plus the two options-field markers (PAD/END). Names the wire numbers
    that would otherwise be magic literals in the codec's encoder/decoder tables
    and the parameter request list."""
    PAD = 0
    SUBNET_MASK = 1
    ROUTER = 3
    HOSTNAME = 12
    REQUESTED_ADDR = 50
    LEASE_TIME = 51
    MESSAGE_TYPE = 53
    SERVER_ID = 54
    PARAM_REQ_LIST = 55
    MESSAGE = 56
    RENEWAL_TIME = 58
    REBINDING_TIME = 59
    VENDOR_CLASS_ID = 60
    CLIENT_ID = 61
    END = 255


class DhcpOptName(StrEnum):
    """The keeper's option-name vocabulary: the (name, value) keys in
    BootpFrame.options, built by build_outbound_options and read by parse_reply. These
    are internal identifiers (not on the wire -- codec maps them to numeric DHCP
    option codes); a StrEnum (each member IS the string) gives one typo-proof
    source instead of the literals repeated across the codec tables, parse_reply
    and the client. The member spellings are historical, so they stay fixed to
    match codec's _OPT_ENCODERS keys and the names _OPT_DECODERS gives option codes."""
    MESSAGE_TYPE = "message-type"
    PARAM_REQ_LIST = "param_req_list"
    REQUESTED_ADDR = "requested_addr"
    SERVER_ID = "server_id"
    HOSTNAME = "hostname"
    VENDOR_CLASS_ID = "vendor_class_id"
    CLIENT_ID = "client_id"
    SUBNET_MASK = "subnet_mask"
    ROUTER = "router"
    LEASE_TIME = "lease_time"
    RENEWAL_TIME = "renewal_time"
    REBINDING_TIME = "rebinding_time"
    MESSAGE = "message"


def mtype_name(code):
    """Readable DHCP message-type name for logging; falls back to type=<n> for a
    code not in MsgType (the reply is untrusted wire input)."""
    try:
        return MsgType(code).name
    except ValueError:
        return f"type={code}"


# Bound for joining the capture backend's reader thread on stop: a stuck
# reader/capture is left to exit on its own rather than hang the main thread.
CAPTURE_THREAD_JOIN_TIMEOUT = 2

# Options we ask the server to include on every DISCOVER/REQUEST (RFC 2132 option
# 55, Parameter Request List). Subnet mask + router drive follow mode's
# cross-subnet decision; lease/server-id/T1/T2 drive renew timing. Many servers
# return ONLY options named in the PRL, so without this the keeper can silently
# miss the mask/router it needs to follow a cross-subnet renumber.
OWN_REQUEST_CODES = [DhcpOptCode.SUBNET_MASK, DhcpOptCode.ROUTER, DhcpOptCode.LEASE_TIME,
                     DhcpOptCode.SERVER_ID, DhcpOptCode.RENEWAL_TIME, DhcpOptCode.REBINDING_TIME]

# Option codes the operator's Send Options must not carry: pad/end, the
# protocol fields the keeper sets itself (50 requested address, 51 lease time,
# 52 overload, 53 message type, 54 server identifier, 55 request list), 82 (relay
# agent, not a client option) and 12 (the Hostname field). Mirrors
# DhcpOptions::REFUSED_CODES in the model, which refuses them on save.
RESERVED_SEND_CODES = frozenset({0, 12, 50, 51, 52, 53, 54, 55, 82, 255})

# Request size (IP datagram bytes). Above MAX_REQUEST_BYTES (a standard Ethernet
# MTU) the request cannot go out in one frame: a configuration error. Above
# RFC2131_SAFE_REQUEST_BYTES it is larger than the 576 every server must accept (RFC 2131
# section 2): only a warning, since most servers take more.
MAX_REQUEST_BYTES = 1500
RFC2131_SAFE_REQUEST_BYTES = 576

# Timing / retry tunables (seconds unless noted).
HEARTBEAT_REFRESH_INTERVAL = 30   # rewrite the heartbeat at least this often while holding a lease
FALLBACK_LEASE_TIME = 3600  # fallback lease time if the server sends none
DORA_ATTEMPTS_PER_STEP = 5          # DISCOVER and REQUEST attempts per acquire
INIT_REBOOT_ATTEMPTS = 2   # INIT-REBOOT REQUEST attempts before falling back to a full DISCOVER
RENEW_ATTEMPTS = 3         # REQUEST attempts per renew
ACQUIRE_REPLY_TIMEOUT = 4  # wait for an OFFER/ACK during acquire
RENEW_REPLY_TIMEOUT = 3    # wait for an ACK during renew
RENEW_UNICAST_ATTEMPTS = 2  # of the RENEW_ATTEMPTS, the first ones go to the server itself, the rest are broadcast
REPLY_QUEUE_MAX = 32       # unread DHCP replies kept for the waiting exchange
NEXT_HOP_ARP_TIMEOUT = 1   # wait for the ARP reply that tells where a unicast RENEW goes
ACQUIRE_BACKOFF_MAX = 8    # max wait between acquire attempts
SEND_RETRY_DELAY = 2       # wait after a failed packet send before retrying
REDISCOVER_ATTEMPTS = 3    # DISCOVER, and REQUEST, attempts while a lease is still held (see DhcpClient.rediscover)
RETRY_PAUSE_MIN = 10       # pause (jittered) after the first unanswered renewal round; it doubles for each further one
RETRY_PAUSE_MAX = 300      # the longest pause between two unanswered renewal rounds
REBIND_PROGRESS_LOG_INTERVAL = 900  # at most one INFO line per this many seconds while REBIND goes unanswered
REPLY_LOG_INTERVAL = 600   # at most one INFO line per this many seconds about an out-of-turn reply
REDORA_BACKOFF_MIN = 10    # initial wait after a failed acquire; also the hold-poll cadence while no carrier

# Caps worst-case re-acquire lag at ~45s even if the link-return fast path (below)
# is missed; the backoff doubles 10 -> 20 -> 40 -> 45.
REDORA_BACKOFF_MAX = 45    # max exponential-backoff wait after a failed acquire
LINK_POLL_INTERVAL = 3     # while UNBOUND, poll interface carrier this often (s) for the link-return fast path
LINK_KICK_DEBOUNCE = 8     # min seconds between link-return re-DORA kicks (damps a flapping link)

# How long a CARP master may be lease-less before the keeper judges it demote-worthy
# (demote_now heartbeat token, honoured by the CARP eligibility hook when demote=1). Long
# enough to cover a normal promotion acquire (INIT-REBOOT sub-1s, a DORA plus one backoff
# retry: ACQUIRE_REPLY_TIMEOUT 4s + REDORA_BACKOFF_MIN 10s .. REDORA_BACKOFF_MAX 45s), so a just-promoted master is
# never demoted mid-acquire; far below the operator-facing HEARTBEAT_STALE_SECS thresholds.
DEMOTE_GRACE = 45

CAPTURE_RETRY_DELAY = 5    # wait before retrying a failed packet-capture start
CAPTURE_WARMUP = 0.5       # let the capture thread attach before the first send
LOOP_ERROR_BACKOFF = 10    # wait after an unexpected main-loop error before retrying

# Logging rate limits (seconds).
# Min gap between two "bpf frame decode error" warnings: an error the decoders let
# escape may hit every frame, or be triggered by crafted WAN frames, and must not
# churn the log rotation.
DECODE_ERROR_LOG_INTERVAL = 10

# Min gap between two tracebacks of a bug in a DHCP send, per client: every failed
# send still logs its line, only the traceback is held back (a bug in the encoder
# fails the same way on each attempt).
BUG_TRACEBACK_LOG_INTERVAL = 300

# Min gap between two "follow_update request failed" lines (a request is asked again on
# each lease or peer ACK that shows the change), and between two "retry failed" lines.
FOLLOW_FAIL_LOG_INTERVAL = 300
LEASE_PULSE_INTERVAL = 3600    # emit a throttled "lease healthy" INFO pulse at most this often while bound

# Steady-state default-route decision (owning / no-default) is DEBUG-logged at most
# this often while unchanged. Any actual change logs immediately at INFO; this only
# throttles the per-tick "still the same" heartbeat so it does not dominate the log
# file (which is written at DEBUG regardless of the GUI view level) and churn the
# rotation, flushing real events out of the retained backups.
RECONCILE_LOG_INTERVAL = 300

# How often the default-route reconciler (mode enforce) re-asserts an already-correct default via
# `route change` (a zebra-resync safety net; see DefaultRouteReconciler._resync_default).
# A CARP promotion re-asserts at once and covers the common case (a real WAN flap
# demotes the CARP role, so recovery rides the promotion); this only bounds the
# residual case -- a desync that never moved the CARP role -- to at most one
# interval of stale advertising. Checked every HEARTBEAT_REFRESH_INTERVAL tick, and idempotent (no
# redistribute flap when already in sync), so a short interval is nearly free.
DEFAULT_ROUTE_RESYNC_INTERVAL = 60

# Follow (VIP-rewrite) throttle + apply-retry.
MIN_FOLLOW_INTERVAL = 60   # min seconds between follow (VIP rewrite) events -- damps flap/spoof storms
FOLLOW_RETRY_DEADLINE = 120  # re-drive follow_update if we are not restarted within this after firing

# Lease-timer math (RFC 2131 defaults + floors).
T1_FACTOR = 0.5            # renew at this fraction of the lease (RFC default)
T2_FACTOR = 0.875          # rebind by this fraction of the lease (RFC default)
MIN_T1 = 30                # floor for the renew timer (very short leases)
LEASE_TIME_FLOOR = 2 * MIN_T1     # floor for an accepted lease time, so a tiny (even hostile) opt-51 can't spin renews

# A lease shorter than this (the server's own option 51, before the LEASE_TIME_FLOOR floor) is
# temporary and ignored: a cable modem hands out such a stop-gap lease while it starts.
# Configurable per keeper (minlease); 0 turns it off.
MIN_LEASE_TIME_DEFAULT = 60
MIN_LEASE_TIME_MAX = 3600

T1_T2_MIN_GAP = 15         # ensure T2 is at least this far past T1

# Wire constants (BOOTP flags, Ethernet/IPv4 broadcast, DHCP ports).
BROADCAST_FLAG = 0x8000    # BOOTP flags: ask the server to broadcast OFFER/ACK
ETHER_BROADCAST = "ff:ff:ff:ff:ff:ff"
ETHER_ZERO = "00:00:00:00:00:00"     # ARP "target unknown" hardware address
IPV4_BROADCAST = "255.255.255.255"   # limited broadcast (never routed off-link)
DHCP_SERVER_PORT = 67
DHCP_CLIENT_PORT = 68

ARP_NUDGE_INTERVAL_MIN = 30  # floor for --arp-nudge so a typo cannot flood the segment
POLICY_PROBLEM_LOG_INTERVAL = 300  # min seconds between "ARP nudge failed" warnings on a persistent send failure


class ExitCode(IntEnum):
    """The keeper's exit statuses. daemon(8) -r restarts the child whatever the status
    (etc/rc.d/carpvipdhcp), so they tell a person why it stopped -- in daemon(8)'s log,
    or to whoever starts a keeper by hand -- not a supervisor what to do. NO_RECORD is
    expected now and then: configd truncates keeper.conf while it rewrites it, and the
    restart finds the record."""
    OK = 0
    NOT_BOUND = 1         # --once: the claim did not bind
    CONFIG_ERROR = 2      # the arguments or the configuration cannot start a keeper
    CAPTURE_UNAVAILABLE = 3  # the raw /dev/bpf capture cannot run on this host
    ALREADY_RUNNING = 4   # a live process holds the pidfile
    PIDFILE_ERROR = 5     # the pidfile cannot be written, or a stale one removed
    NO_RECORD = 6         # --keeper-id has no record in --conf


class Phase(StrEnum):
    """Which exchange saw a changed ACK -- log text and policy input at once.
    FollowPolicy relaxes its expected-server check on REBIND (at T2 any server
    may legitimately answer). A StrEnum so the member both compares by value and
    formats to its label in log lines."""
    DORA = "DORA"
    INIT_REBOOT = "INIT-REBOOT"
    RENEW = "RENEW"
    REBIND = "REBIND"
    PEER_ACK = "PEER-ACK"


class TimingSource(StrEnum):
    """Where the lease timers (T1/T2) came from: the heartbeat 'src' token and the
    log label. A StrEnum (like Phase) so the member both is its wire token and
    formats to that token in the heartbeat / log lines status.py parses."""
    SERVER = "server"     # DHCP option 58/59 supplied them
    DERIVED = "derived"   # RFC 0.5 / 0.875 of the lease
