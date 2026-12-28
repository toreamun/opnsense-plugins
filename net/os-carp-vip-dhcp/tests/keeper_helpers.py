"""Helpers shared by the keeper and client test modules: builders for a keeper or a
client in a known state, fake replies and captures, a fake clock."""
# pylint: disable=protected-access, missing-function-docstring
import logging
import select
import time
import types

from conftest import CHADDR, CHADDR_STR, no_jitter


def _woken(keeper):
    """True if the keeper's wake socket has a pending byte (the loop would
    return at once). Non-destructive peek via select."""
    return bool(select.select([keeper._wake_r], [], [], 0)[0])


def _client(lk, id_opts=None, on_changed=None, min_lease_time=0, is_backup=None):
    """A bare DhcpClient with stub hooks and a captured send list -- the
    protocol tests need no Keeper and no capture backend."""
    c = lk.DhcpClient(None, CHADDR_STR, CHADDR_STR,
                      lk.ClientOptions(tuple(id_opts or []), min_lease_time=min_lease_time),
                      hooks=lk.DhcpHooks(
                          is_stopping=lambda: False,
                          is_backup=is_backup or (lambda: False),
                          ensure_capture=lambda: None,
                          on_changed_address=on_changed or (lambda *a: False)))
    c.sent = []
    c.exchange.send = lambda mtype, extra, ciaddr="0.0.0.0", **_kw: c.sent.append((mtype, extra, ciaddr))
    return c


def _keeper(lk, **kw):
    """A Keeper on the canonical test identity (iface/vMAC/VIP), hbfile off."""
    kw.setdefault("heartbeat_path", None)
    return lk.Keeper("eth0", CHADDR_STR, "100.64.4.7", **kw)


def _ifc(monkeypatch, lk, text):
    # Stub the shared syscmd.run (via subprocess.run) with one ifconfig text output.
    monkeypatch.setattr(lk.subprocess, "run",
                        lambda *a, **kw: types.SimpleNamespace(returncode=0, stdout=text))


def _follow_keeper(lk, tmp_path, **kw):
    keeper = _keeper(lk, follow_enabled=True, **kw)
    keeper._follow_policy._follow_time_file = str(tmp_path / "follow_state")
    keeper._dhcp.binding.server_id = "100.64.4.1"
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper.fired = []

    # Record the dispatched address and report success (True), matching the real
    # _request_follow's bool contract that on_changed_address now branches on.
    def _rec_follow_update(ip):
        keeper.fired.append(ip)
        return True
    keeper._follow_policy._request_follow = _rec_follow_update
    keeper._follow_policy._publish_mismatch = lambda got, want: None
    keeper._dhcp.release = lambda *a: None
    return keeper


def _reply(lk, mtype, yiaddr: "str | None" = None, *,  # pylint: disable=too-many-arguments
           server: "str | None" = "100.64.4.1", lease: "int | None" = 1800,
           t1: "int | None" = None, t2: "int | None" = None, router: "str | None" = None,
           message: "bytes | str | None" = None, mask: "str | None" = None, giaddr: "str | None" = None):
    # Keyword builder for DhcpReply so call sites name the field they set instead
    # of padding positional Nones (the NamedTuple order is mtype, yiaddr, server_id,
    # lease_time, t1, t2, router, message, subnet_mask, giaddr).
    return lk.DhcpReply(mtype, yiaddr, server, lease, t1, t2, router, message, mask, giaddr)


def _ack(lk, yiaddr, server="100.64.4.1"):
    return _reply(lk, lk.ACK, yiaddr, server=server)


def _dhcp_frame(lk, xid, options, *, yiaddr="100.64.4.7",  # pylint: disable=too-many-arguments
                chaddr=CHADDR, op=None, giaddr="0.0.0.0"):
    """A BootpFrame as the capture would hand it
    to the keeper."""
    return lk.BootpFrame(lk.BootpOp.REPLY if op is None else op, xid, yiaddr, chaddr, giaddr, options)


def _peer_ack(lk, yiaddr, xid=0x22222222, server="100.64.4.1",
              chaddr=CHADDR):
    """A DHCP ACK on our shared chaddr but a DIFFERENT xid -- i.e. the peer's."""
    return _dhcp_frame(lk, xid, [(lk.DhcpOptCode.MESSAGE_TYPE, lk.ACK), (lk.DhcpOptCode.SERVER_ID, server),
                                 (lk.DhcpOptCode.LEASE_TIME, 1800)], yiaddr=yiaddr, chaddr=chaddr)


class _FakeCapture:
    """A no-op capture for tests that drive the keeper's send paths (nudge/DORA) without a
    real /dev/bpf socket: the send methods just succeed, so the ArpNudge stamps its clock."""
    def __init__(self, *_a, **_k):
        self.promisc = False
        self.vlan_pcp_error = None

    def start(self):
        return True

    def stop(self):
        pass

    def is_alive(self):
        return True

    def send_arp_request(self, *_a):
        pass

    def send_dhcp(self, _msg):
        pass


def _nudge_keeper(lk, arp_nudge_interval=240, heartbeat_path=None, **kwargs):
    keeper = _keeper(lk, heartbeat_path=heartbeat_path, arp_nudge_interval=arp_nudge_interval, **kwargs)

    # No-op send so the nudge succeeds without a real bpf fd. The ArpNudge holds its own
    # capture reference (bound at construction), so swap both.
    keeper._capture = keeper._nudge._capture = _FakeCapture()
    keeper._dhcp.binding.yiaddr = "100.64.4.7"
    keeper._dhcp.binding.server_id = "100.64.4.1"
    keeper._probe_carp_master = lambda: True   # the real probe needs ifconfig
    return keeper


def _ack_gw(lk, yiaddr, router, server="100.64.4.1", mask=None):
    return _reply(lk, lk.ACK, yiaddr, server=server, router=router, mask=mask)


class _RecordingReconciler:
    """Stand-in for DefaultRouteReconciler that records reconcile() args and
    request_resync() calls, so the keeper-side 0/0 wiring can be asserted without a
    real route(8) probe."""
    def __init__(self, enabled=True):
        self.enabled = enabled
        self.calls = []
        self.resync_requests = 0

    def reconcile(self, master, bound, gateway):
        self.calls.append((master, bound, gateway))

    def request_resync(self):
        self.resync_requests += 1


def _route_keeper(lk, *, master: "bool | None" = True, yiaddr: "str | None" = "100.64.4.7",
                  vhid: "int | None" = 254):
    """A keeper in enforce mode and the recorder of its default-route reconciles. Its CARP
    probe says `master`, and its lease (none when yiaddr is None) named the gateway 100.64.4.1."""
    k = _keeper(lk, vhid=vhid, default_route_mode="enforce")
    rec = k._default_reconciler = _RecordingReconciler()
    k._probe_carp_master = lambda: master
    k._dhcp.binding.yiaddr, k._dhcp.binding.lease_router = yiaddr, "100.64.4.1"
    return k, rec


def _rebind_window_keeper(lk, monkeypatch, window=60):
    # A master whose T1 RENEW fails and whose every REBIND goes unanswered (an ISP
    # that ignores them, #128), driven through the real loop on a fake clock that
    # moves for the sleeps AND for each unanswered exchange (RENEW_ATTEMPTS x
    # RENEW_REPLY_TIMEOUT), as on a real line. Jitter off, so the cadence is exact. The
    # lease's age is unknown, so `window` seconds after T1 it is given up, and DISCOVERs
    # (unanswered too) take turns with the REBINDs.
    k = _nudge_keeper(lk, arp_nudge_interval=30, vhid=254, default_route_mode="off")
    clock = {"now": 1_000_000.0}
    monkeypatch.setattr(time, "time", lambda: clock["now"])
    monkeypatch.setattr(time, "monotonic", lambda: clock["now"])
    no_jitter(monkeypatch)

    sends, rebinds = [], []
    monkeypatch.setattr(k._nudge._capture, "send_arp_request",
                        lambda *a, **kw: sends.append(clock["now"]))

    def sleep(secs, **_kw):
        clock["now"] += secs
        return True

    def renew(rebind=False):
        if rebind:
            rebinds.append(clock["now"])
        clock["now"] += lk.RENEW_ATTEMPTS * lk.RENEW_REPLY_TIMEOUT  # no answer to any attempt
        return False
    monkeypatch.setattr(k, "_wait_and_serve", sleep)
    monkeypatch.setattr(lk.BoundLeasePass, "_wait_for_t1", lambda _pass, _secs: True)   # T1 reached
    monkeypatch.setattr(k._dhcp.binding, "renewal_times", lambda: (0, window, "test"))

    def rediscover(_may_change_address, _until):
        clock["now"] += 18                     # three attempts of 4 s, 2 s and 4 s between them
        return False
    monkeypatch.setattr(k._dhcp, "renew", renew)
    monkeypatch.setattr(k._dhcp, "rediscover", rediscover)
    return k, clock, sends, rebinds


def no_pauses(monkeypatch, lk):
    """The pauses between an exchange's attempts take no time. Stubbing time.sleep
    alone is not enough: the pause counts on the monotonic clock, so with sleep a no-op
    it would spin for the real seconds."""
    monkeypatch.setattr(lk.DhcpClient, "_pause", lambda _self, _secs: None)


def _unanswered_client(lk, monkeypatch, roles):
    # A client whose server never answers; `roles` is what the CARP probe says before
    # each attempt that asks, the last value repeating. Returns it and what it sent.
    roles = list(roles)
    c = _client(lk, is_backup=lambda: (roles.pop(0) if len(roles) > 1 else roles[0]) is False)
    sent = []
    monkeypatch.setattr(c.exchange, "send", lambda mtype, *_a, **_kw: sent.append(mtype))
    monkeypatch.setattr(c.exchange, "wait_for_reply", lambda *_a, **_kw: None)
    no_pauses(monkeypatch, lk)
    return c, sent


_BOOTSTRAP = {"server": "192.168.100.1", "lease": 30, "router": "192.168.100.1",
              "mask": "255.255.255.0"}   # a cable modem's own lease while it starts


def _answering_client(lk, monkeypatch, answers, **kw):
    """A client whose every send is answered at once by the next reply in `answers`
    (None = silence), through the real wait_for_reply; timeouts and backoff
    shortened so a full DORA runs in well under a second."""
    monkeypatch.setattr("leasekeeper.dhcp.dhcpclient.ACQUIRE_REPLY_TIMEOUT", 0.05)
    monkeypatch.setattr("leasekeeper.dhcp.dhcpclient.RENEW_REPLY_TIMEOUT", 0.05)
    no_pauses(monkeypatch, lk)

    c = _client(lk, **kw)
    replies = iter(answers)

    def send(mtype, extra, ciaddr="0.0.0.0", **_kw):
        c.sent.append((mtype, extra, ciaddr))
        rx = next(replies, None)
        if rx is not None:
            c.feed(rx)
    c.exchange.send = send
    return c


_REAL = {"server": "100.64.4.1", "lease": 1800, "router": "100.64.4.1", "mask": "255.255.255.0"}


def _temp_ack(lk):
    return _reply(lk, lk.ACK, "192.168.100.10", **_BOOTSTRAP)


class _RecordingVmac:
    """A VmacEgress stand-in that records what the keeper asks of it."""

    def __init__(self, order=None):
        self.order = order if order is not None else []
        self.enabled = True

    def reconcile(self, master):
        self.order.append(("vmac", master))

    def teardown_unless_master(self, probe, *, remove_leftover=False):
        self.order.append(("teardown", probe(), remove_leftover))

    def status(self):
        return "built"


def _renewed_by(lk, client, server, yiaddr="100.64.4.7", rebind=False):
    client.exchange.wait_for_reply = lambda *a: _reply(lk, lk.ACK, yiaddr, server=server)
    return client.renew(rebind=rebind)


def _fake_clock(monkeypatch, start=1_000_000.0):
    """One clock for time.time, time.monotonic and time.sleep: a sleep moves it, and a
    test moves it for whatever else takes time (clock["now"] += secs). time.time_ns
    follows it too: from Python 3.13 logging stamps a record (LogRecord.created) with
    it, and tests compare those stamps."""
    clock = {"now": start}
    monkeypatch.setattr(time, "time", lambda: clock["now"])
    monkeypatch.setattr(time, "time_ns", lambda: round(clock["now"] * 1_000_000_000))
    monkeypatch.setattr(time, "monotonic", lambda: clock["now"])

    def sleep(secs):
        clock["now"] += secs
    monkeypatch.setattr(time, "sleep", sleep)
    return clock


class _ScriptedEvent:
    """Stands in for the client's reply event, so the client's own reply wait runs on
    the fake clock: wait() first calls on_wait (where a test feeds a reply), and when
    nothing was fed it takes its timeout on the clock."""

    def __init__(self, clock, on_wait=lambda: None):
        self._clock, self._set, self.on_wait = clock, False, on_wait

    def clear(self):
        self._set = False

    def set(self):
        self._set = True

    def is_set(self):
        return self._set

    def wait(self, timeout=None):
        self.on_wait()
        if not self._set:
            self._clock["now"] += timeout
        return self._set


def _wire_client(lk, monkeypatch, replies=(), real_wait=False):
    """A DhcpClient whose own Exchange.send runs and whose frames are encoded by the real
    capture backend and kept in c.frames (c.kinds has each message type). Reply waits
    come from `replies`, in order; a wait with no reply left, or a None, takes its whole
    timeout on the fake clock. real_wait: the client's own reply wait runs instead, on a
    _ScriptedEvent (c.exchange._reply_ready)."""
    clock = _fake_clock(monkeypatch)
    no_jitter(monkeypatch)
    c = _client(lk)

    capture = lk.BpfCapture("eth0", False, lambda _f: None, lambda _f: None)
    c.frames, c.kinds, c.replies = [], [], list(replies)
    capture._write = c.frames.append
    c.exchange._capture = c.next_hop_query._capture = capture
    del c.exchange.send            # _client's recorder; the class's method is back
    send = c.exchange.send

    def send_dhcp(mtype, extra, ciaddr="0.0.0.0", **kwargs):
        c.kinds.append(mtype)
        send(mtype, extra, ciaddr, **kwargs)

    def wait(_want, timeout, *_a):
        rx = c.replies.pop(0) if c.replies else None
        if rx is None:
            clock["now"] += timeout
        return rx
    c.exchange.send = send_dhcp
    if real_wait:
        c.exchange._reply_ready = _ScriptedEvent(clock)
    else:
        c.exchange.wait_for_reply = wait
    return c, clock


_TICK = 2      # seconds one maintenance tick takes on the fake clock


def _clock_keeper(lk, monkeypatch, lease=600, real_sleep=False, tick=_TICK):
    """A master on a fake clock, bound through a real INIT-REBOOT exchange: the REQUEST
    goes out at k.t0 and the ACK comes 2 s later. k.requests has the time of every
    REQUEST, k.exchanges the start of every renew() call, and k.replies feeds the reply
    waits in order (none left, or a None: the wait takes its whole timeout). Each
    maintenance tick takes `tick` seconds, as the ifconfig and route checks do on a
    real node."""
    k = _nudge_keeper(lk, arp_nudge_interval=30, vhid=254, default_route_mode="off")
    clock = _fake_clock(monkeypatch)
    no_jitter(monkeypatch)
    dhcp = k._dhcp
    k.requests, k.exchanges, k.replies, k.on_sleep = [], [], [], lambda: None
    k.ack = _reply(lk, lk.ACK, "100.64.4.7", lease=lease)

    # The no-op capture: the client's own send path runs.
    dhcp.exchange._capture = dhcp.next_hop_query._capture = k._capture

    send = dhcp.exchange.send

    def send_dhcp(*args, **kwargs):
        k.requests.append(clock["now"])
        send(*args, **kwargs)
    dhcp.exchange.send = send_dhcp

    def wait(_want, timeout, *_a):
        rx = k.replies.pop(0) if k.replies else None
        if rx is None:
            clock["now"] += timeout
        return rx
    dhcp.exchange.wait_for_reply = wait

    renew = dhcp.renew

    def recorded_renew(rebind=False):
        k.exchanges.append(clock["now"])
        return renew(rebind=rebind)
    dhcp.renew = recorded_renew

    def sleep(secs, **_kw):
        clock["now"] += secs
        k.on_sleep()
        return not k._signals.stopping

    def maintenance_tick(master=True, **_kw):
        clock["now"] += tick
        return master
    if not real_sleep:
        monkeypatch.setattr(k, "_wait_and_serve", sleep)
    monkeypatch.setattr(k, "_maintenance_tick", maintenance_tick)

    dhcp.binding.yiaddr = None
    k.t0 = clock["now"]
    k.replies.append(k.ack)
    assert dhcp.init_reboot("100.64.4.7")
    clock["now"] += 2                      # the ACK took 2 s
    return k, clock


def _messages(caplog, text, level=logging.INFO):
    return [m for r in caplog.records if r.levelno == level and text in (m := r.getMessage())]


def _wall_clock(monkeypatch):
    """Put time.time under the test's control: the wall clock is `.now`, stepped by the
    test; the monotonic clock keeps running as it does."""
    wall = types.SimpleNamespace(now=1_800_000_000.0)
    monkeypatch.setattr(time, "time", lambda: wall.now)
    return wall
