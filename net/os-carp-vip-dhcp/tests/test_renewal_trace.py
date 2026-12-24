"""The order of what one pass over a held lease does: the T1 wait, RENEW, REBIND and the
expiry, recorded as one trace per scenario on a fake clock.

The other loop tests each assert one property (a time, a count, a log line). These pin
the whole sequence of side effects inside the pass, in order: every sleep, every
maintenance tick, every DHCP frame handed to the capture (message type, ciaddr, IP
destination, flags, secs, which exchange) and every log line. A change that moves code
without meaning to change behaviour must leave every trace as it is; a change that means
to (unicast RENEW, say) shows its effect as the diff of these literals.

Times are seconds since the REQUEST that obtained the lease. The wall-clock times the log
lines name (~HH:MM) are written as the same seconds (t+N), and xids as which exchange
they belong to, so the traces do not depend on the time zone or the random xid.

To record the traces again after an intended change: TRACE_RECORD=1 pytest -s on this
file prints each scenario's trace instead of comparing it.
"""
# pylint: disable=missing-function-docstring,protected-access
import logging
import os
import re
import sys

from keeper_helpers import _TICK, _clock_keeper, _reply


_RECORD = bool(os.environ.get("TRACE_RECORD"))
_ADDR = "100.64.4.7"


class _Pass:  # pylint: disable=too-many-instance-attributes
    """One pass over a held lease, recorded. Binds a master through a real INIT-REBOOT
    (see _clock_keeper) and replaces the sleep, the maintenance tick, the reply wait and
    the capture's send with recorders on the same fake clock.

    `answers` maps "RENEW"/"REBIND" to the replies their waits get, in order (none
    left: the wait takes its whole timeout). on_sleep(k, clock, phase) runs after each
    sleep; on_tick(k, n, phase) decides the role each maintenance tick reports (True
    unless it returns False: a demotion); on_role_tick(k) runs inside each role tick
    (the poll after a failed exchange), before the real one."""

    def __init__(self, lk, monkeypatch, *, lease=600, answers=None,  # pylint: disable=too-many-arguments
                 on_sleep=None, on_tick=None, on_role_tick=None):
        self.k, self.clock = _clock_keeper(lk, monkeypatch, lease=lease)
        self.trace, self._xids, self._ticks, self.phase = [], {}, 0, "T1 wait"
        self._answers = {phase: list(replies) for phase, replies in (answers or {}).items()}
        self._on_sleep, self._on_tick = on_sleep, on_tick

        dhcp = self.k._dhcp
        monkeypatch.setattr(self.k, "_wait_and_serve", self._sleep)
        monkeypatch.setattr(self.k, "_maintenance_tick", self._tick)
        real_role_tick = self.k._role_tick

        def role_tick(*args, **kwargs):
            self.record("role tick")
            if on_role_tick:
                on_role_tick(self.k)
            return real_role_tick(*args, **kwargs)
        monkeypatch.setattr(self.k, "_role_tick", role_tick)
        self._renew = dhcp.renew
        dhcp.renew = self._phased_renew
        dhcp._wait_for_dhcp_reply = self._wait
        self.k._capture.send_dhcp = self._send

        for name, module in list(sys.modules.items()):   # wherever the pass's code lives
            if name.startswith("leasekeeper.") and hasattr(module, "clock_at"):
                monkeypatch.setattr(module, "clock_at", lambda offset: f"t+{self._now() + offset:.0f}")
        self._log = logging.getLogger(lk.LOGGER_NAME)

    def _now(self):
        return self.clock["now"] - self.k.t0

    def record(self, what):
        self.trace.append(f"{self._now():7.1f} {what}")

    def _sleep(self, secs, **_kw):
        self.record(f"sleep {secs:g}")
        self.clock["now"] += secs
        if self._on_sleep:
            self._on_sleep(self.k, self.clock, self.phase)
        return not self.k._signals.stopping

    def _tick(self, master=True, pulse=True, **_kw):
        self.clock["now"] += _TICK
        self._ticks += 1
        if self._on_tick and self._on_tick(self.k, self._ticks, self.phase) is False:
            master = False
            self.k._role.poll(False)
        self.record(f"tick{'' if pulse else ' no-pulse'}{'' if master else ' -> backup'}")
        return master

    def _phased_renew(self, rebind=False):
        self.phase = "REBIND" if rebind else "RENEW"
        return self._renew(rebind=rebind)

    def _wait(self, _want, timeout, *_a):
        replies = self._answers.get(self.phase, [])
        rx = replies.pop(0) if replies else None
        if rx is None:
            self.clock["now"] += timeout
            self.record(f"no reply in {timeout:g}")
        else:
            self.record(f"reply {getattr(rx.mtype, 'name', rx.mtype)}")
        return rx

    def _send(self, msg):
        mtype = msg.options[0][1]
        n = self._xids.setdefault(msg.xid, len(self._xids) + 1)
        self.record(f"send {getattr(mtype, 'name', mtype)} ciaddr={msg.ciaddr} dst={msg.ip_dst} "
                    f"flags={msg.flags:#06x} secs={msg.secs} exchange={n}")

    def run(self, prepare=None):
        """prepare(k) runs just before the one _maintain_step; returns the trace."""
        handler = _LogRecorder(self)
        level = self._log.level
        self._log.addHandler(handler)
        self._log.setLevel(logging.DEBUG)
        try:
            if prepare:
                prepare(self.k)
            self.k._maintain_step()
        finally:
            self._log.removeHandler(handler)
            self._log.setLevel(level)

        self.record(f"end bound={self.k._dhcp.binding.yiaddr} master={self.k._role.last_known_master}")
        return self.trace


class _LogRecorder(logging.Handler):
    """Every log line of the pass into its trace, with the random xid taken out."""

    def __init__(self, recorder):
        super().__init__(logging.DEBUG)
        self._recorder = recorder

    def emit(self, record):
        msg = re.sub(r"xid 0x[0-9a-f]+", "xid", record.getMessage())
        self._recorder.record(f"log {record.levelname} {msg}")


def _run(lk, monkeypatch, *, prepare=None, **kwargs):
    return _Pass(lk, monkeypatch, **kwargs).run(prepare)


def _check(name, trace, expected):
    if _RECORD:
        print(f"\n{name} = [")
        for line in trace:
            print(_literal(line))
        print("]")
        return
    assert trace == expected


def _literal(line, width=116):
    """One trace line as a list item, split at spaces into adjacent string literals when it
    would pass the line-length limit."""
    pieces, rest = [], line
    while len(repr(rest)) > width - 4:
        cut = rest.rfind(" ", 0, width - 6)
        pieces.append(rest[:cut + 1])
        rest = rest[cut + 1:]
    pieces.append(rest)
    return "\n".join(f"    {p!r}" for p in pieces) + ","


def _ack(lk, lease=600):
    return _reply(lk, lk.ACK, _ADDR, lease=lease)


def _nak(lk):
    return _reply(lk, lk.NAK, None)


# ---- the scenarios ----

def test_trace_renew_answered(lk, monkeypatch):
    trace = _run(lk, monkeypatch, answers={"RENEW": [_ack(lk)]})
    _check("RENEW_ANSWERED", trace, RENEW_ANSWERED)


def test_trace_renew_unanswered_then_rebind_answered(lk, monkeypatch):
    trace = _run(lk, monkeypatch, answers={"REBIND": [None, None, None, None, _ack(lk)]})
    _check("REBIND_ANSWERED", trace, REBIND_ANSWERED)


def test_trace_unanswered_until_t2(lk, monkeypatch):
    # Nothing answers: RENEW at T1, REBIND until T2, then the lease is given up before
    # its expiry: when the last exchange, begun just before T2, has run its retries.
    trace = _run(lk, monkeypatch, lease=120)  # T1 60, T2 105, expiry 120
    _check("UNANSWERED_UNTIL_T2", trace, UNANSWERED_UNTIL_T2)


def test_trace_nak_to_renew(lk, monkeypatch):
    trace = _run(lk, monkeypatch, answers={"RENEW": [_nak(lk)]})
    _check("NAK_TO_RENEW", trace, NAK_TO_RENEW)


def test_trace_nak_to_rebind(lk, monkeypatch):
    trace = _run(lk, monkeypatch, answers={"REBIND": [_nak(lk)]})
    _check("NAK_TO_REBIND", trace, NAK_TO_REBIND)


def test_trace_demotion_in_the_t1_wait(lk, monkeypatch):
    trace = _run(lk, monkeypatch, on_tick=lambda _k, n, _phase: n < 3)
    _check("DEMOTION_IN_T1_WAIT", trace, DEMOTION_IN_T1_WAIT)


def test_trace_demotion_after_a_failed_renew(lk, monkeypatch):
    trace = _run(lk, monkeypatch, on_tick=lambda _k, _n, phase: phase != "RENEW")
    _check("DEMOTION_AFTER_FAILED_RENEW", trace, DEMOTION_AFTER_FAILED_RENEW)


def test_trace_stop_in_the_rebind_sleep(lk, monkeypatch):
    def stop_in_rebind(k, _clock, phase):
        if phase == "REBIND":
            k._signals.request_stop()
    trace = _run(lk, monkeypatch, on_sleep=stop_in_rebind,
                 answers={"REBIND": [None]})
    _check("STOP_IN_REBIND_SLEEP", trace, STOP_IN_REBIND_SLEEP)


def test_trace_early_renew_answered(lk, monkeypatch):
    trace = _run(lk, monkeypatch, answers={"RENEW": [_ack(lk)]},
                 prepare=lambda k: k._role.request_renew())
    _check("EARLY_RENEW_ANSWERED", trace, EARLY_RENEW_ANSWERED)


def test_trace_early_renew_unanswered(lk, monkeypatch):
    trace = _run(lk, monkeypatch, lease=120, prepare=lambda k: k._role.request_renew())
    _check("EARLY_RENEW_UNANSWERED", trace, EARLY_RENEW_UNANSWERED)


def test_trace_woken_after_t2(lk, monkeypatch):
    done = []

    def stall_once(_k, clock, _phase):
        if not done:
            done.append(1)
            clock["now"] += 540                 # the first sleep stalls past T2 (525 s)
    trace = _run(lk, monkeypatch, on_sleep=stall_once, answers={"REBIND": [_ack(lk)]})
    _check("WOKEN_AFTER_T2", trace, WOKEN_AFTER_T2)


def test_trace_lease_taken_in_the_t1_sleep(lk, monkeypatch):
    # A follow adopts the peer's lease during a T1 sleep: the wait ends at once, before
    # any upkeep on the old lease, and the next pass times the new one.
    done = []

    def adopt_once(k, _clock, _phase):
        if not done:
            done.append(1)
            k._dhcp.adopt(_reply(lk, lk.ACK, "100.64.4.60", lease=120))
    trace = _run(lk, monkeypatch, on_sleep=adopt_once)
    _check("LEASE_TAKEN_IN_T1_SLEEP", trace, LEASE_TAKEN_IN_T1_SLEEP)


def test_trace_stop_during_the_role_poll_after_a_failed_renew(lk, monkeypatch):
    # A stop that lands while the role is polled after an unanswered RENEW is seen in
    # the same step: no "RENEW failed" line, no REBIND.
    trace = _run(lk, monkeypatch, on_role_tick=lambda k: k._signals.request_stop())
    _check("STOP_DURING_ROLE_POLL", trace, STOP_DURING_ROLE_POLL)


def test_trace_woken_after_the_expiry(lk, monkeypatch):
    done = []

    def stall_once(_k, clock, _phase):
        if not done:
            done.append(1)
            clock["now"] += 700                 # past the expiry (600 s)
    trace = _run(lk, monkeypatch, on_sleep=stall_once)
    _check("WOKEN_AFTER_EXPIRY", trace, WOKEN_AFTER_EXPIRY)


# ---- the expected traces (recorded with TRACE_RECORD=1 on the code before a move) ----

RENEW_ANSWERED = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   34.0 tick',
    '   34.0 sleep 30',
    '   66.0 tick',
    '   66.0 sleep 30',
    '   98.0 tick',
    '   98.0 sleep 30',
    '  130.0 tick',
    '  130.0 sleep 30',
    '  162.0 tick',
    '  162.0 sleep 30',
    '  194.0 tick',
    '  194.0 sleep 30',
    '  226.0 tick',
    '  226.0 sleep 30',
    '  258.0 tick',
    '  258.0 sleep 30',
    '  290.0 tick',
    '  290.0 sleep 10',
    '  302.0 tick',
    '  302.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '  302.0 reply ACK',
    '  302.0 log DEBUG DHCP RENEW ok 100.64.4.7 (lease=600s, expires ~t+902)',
    '  302.0 log INFO ARP nudge active: who-has 100.64.4.1 tell 100.64.4.7 (src 00:00:5e:00:01:fe) every 30s',
    '  302.0 end bound=100.64.4.7 master=True',
]

REBIND_ANSWERED = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   34.0 tick',
    '   34.0 sleep 30',
    '   66.0 tick',
    '   66.0 sleep 30',
    '   98.0 tick',
    '   98.0 sleep 30',
    '  130.0 tick',
    '  130.0 sleep 30',
    '  162.0 tick',
    '  162.0 sleep 30',
    '  194.0 tick',
    '  194.0 sleep 30',
    '  226.0 tick',
    '  226.0 sleep 30',
    '  258.0 tick',
    '  258.0 sleep 30',
    '  290.0 tick',
    '  290.0 sleep 10',
    '  302.0 tick',
    '  302.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '  305.0 no reply in 3',
    '  305.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 1, xid)',
    '  305.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=3 exchange=1',
    '  308.0 no reply in 3',
    '  308.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 2, xid)',
    '  308.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=6 exchange=1',
    '  311.0 no reply in 3',
    '  311.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 3, xid)',
    '  311.0 role tick',
    '  311.0 log WARNING DHCP RENEW failed at T1 (3 REQUESTs, no reply) -- trying REBIND until ~t+525',
    '  311.0 sleep 10',
    '  323.0 tick no-pulse',
    '  323.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=21 exchange=1',
    '  326.0 no reply in 3',
    '  326.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 1, xid)',
    '  326.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=24 exchange=1',
    '  329.0 no reply in 3',
    '  329.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 2, xid)',
    '  329.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=27 exchange=1',
    '  332.0 no reply in 3',
    '  332.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 3, xid)',
    '  332.0 role tick',
    '  332.0 sleep 10',
    '  344.0 tick no-pulse',
    '  344.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=42 exchange=1',
    '  347.0 no reply in 3',
    '  347.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 1, xid)',
    '  347.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=45 exchange=1',
    '  347.0 reply ACK',
    '  347.0 log INFO DHCP REBIND ok 100.64.4.7 (lease=600s, expires ~t+944)',
    '  347.0 log INFO ARP nudge active: who-has 100.64.4.1 tell 100.64.4.7 (src 00:00:5e:00:01:fe) every 30s',
    '  347.0 end bound=100.64.4.7 master=True',
]

UNANSWERED_UNTIL_T2 = [
    ('    2.0 log DEBUG DHCP lease 120s; renew at T1=60s (~t+60), rebind by T2=105s (~t+105) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   34.0 tick',
    '   34.0 sleep 26',
    '   62.0 tick',
    '   62.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '   65.0 no reply in 3',
    '   65.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 1, xid)',
    '   65.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=3 exchange=1',
    '   68.0 no reply in 3',
    '   68.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 2, xid)',
    '   68.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=6 exchange=1',
    '   71.0 no reply in 3',
    '   71.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 3, xid)',
    '   71.0 role tick',
    '   71.0 log WARNING DHCP RENEW failed at T1 (3 REQUESTs, no reply) -- trying REBIND until ~t+105',
    '   71.0 sleep 10',
    '   83.0 tick no-pulse',
    '   83.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=21 exchange=1',
    '   86.0 no reply in 3',
    '   86.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 1, xid)',
    '   86.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=24 exchange=1',
    '   89.0 no reply in 3',
    '   89.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 2, xid)',
    '   89.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=27 exchange=1',
    '   92.0 no reply in 3',
    '   92.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 3, xid)',
    '   92.0 role tick',
    '   92.0 sleep 10',
    '  104.0 tick no-pulse',
    '  104.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=42 exchange=1',
    '  107.0 no reply in 3',
    '  107.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 1, xid)',
    '  107.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=45 exchange=1',
    '  110.0 no reply in 3',
    '  110.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 2, xid)',
    '  110.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=48 exchange=1',
    '  113.0 no reply in 3',
    '  113.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 3, xid)',
    '  113.0 role tick',
    ('  113.0 log ERROR DHCP lease given up at the end of its REBIND window, 7s before it expires (9 REQUESTs, no '
     'reply since the renewal began) -- re-acquiring (back to DORA)'),
    '  113.0 end bound=None master=True',
]

NAK_TO_RENEW = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   34.0 tick',
    '   34.0 sleep 30',
    '   66.0 tick',
    '   66.0 sleep 30',
    '   98.0 tick',
    '   98.0 sleep 30',
    '  130.0 tick',
    '  130.0 sleep 30',
    '  162.0 tick',
    '  162.0 sleep 30',
    '  194.0 tick',
    '  194.0 sleep 30',
    '  226.0 tick',
    '  226.0 sleep 30',
    '  258.0 tick',
    '  258.0 sleep 30',
    '  290.0 tick',
    '  290.0 sleep 10',
    '  302.0 tick',
    '  302.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '  302.0 reply NAK',
    '  302.0 log WARNING DHCP RENEW got NAK -- lease revoked, re-acquiring',
    '  302.0 end bound=None master=True',
]

NAK_TO_REBIND = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   34.0 tick',
    '   34.0 sleep 30',
    '   66.0 tick',
    '   66.0 sleep 30',
    '   98.0 tick',
    '   98.0 sleep 30',
    '  130.0 tick',
    '  130.0 sleep 30',
    '  162.0 tick',
    '  162.0 sleep 30',
    '  194.0 tick',
    '  194.0 sleep 30',
    '  226.0 tick',
    '  226.0 sleep 30',
    '  258.0 tick',
    '  258.0 sleep 30',
    '  290.0 tick',
    '  290.0 sleep 10',
    '  302.0 tick',
    '  302.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '  305.0 no reply in 3',
    '  305.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 1, xid)',
    '  305.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=3 exchange=1',
    '  308.0 no reply in 3',
    '  308.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 2, xid)',
    '  308.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=6 exchange=1',
    '  311.0 no reply in 3',
    '  311.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 3, xid)',
    '  311.0 role tick',
    '  311.0 log WARNING DHCP RENEW failed at T1 (3 REQUESTs, no reply) -- trying REBIND until ~t+525',
    '  311.0 sleep 10',
    '  323.0 tick no-pulse',
    '  323.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=21 exchange=1',
    '  323.0 reply NAK',
    '  323.0 log WARNING DHCP REBIND got NAK -- lease revoked, re-acquiring',
    '  323.0 end bound=None master=True',
]

DEMOTION_IN_T1_WAIT = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   34.0 tick',
    '   34.0 sleep 30',
    '   66.0 tick',
    '   66.0 sleep 30',
    '   98.0 log INFO lost CARP master for vhid 254 -- ARP nudges pause on this node',
    '   98.0 tick -> backup',
    '   98.0 sleep 30',
    '  130.0 tick -> backup',
    '  130.0 sleep 30',
    '  162.0 tick -> backup',
    '  162.0 sleep 30',
    '  194.0 tick -> backup',
    '  194.0 sleep 30',
    '  226.0 tick -> backup',
    '  226.0 sleep 30',
    '  258.0 tick -> backup',
    '  258.0 sleep 30',
    '  290.0 tick -> backup',
    '  290.0 sleep 10',
    '  302.0 tick -> backup',
    '  302.0 end bound=100.64.4.7 master=False',
]

DEMOTION_AFTER_FAILED_RENEW = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   34.0 tick',
    '   34.0 sleep 30',
    '   66.0 tick',
    '   66.0 sleep 30',
    '   98.0 tick',
    '   98.0 sleep 30',
    '  130.0 tick',
    '  130.0 sleep 30',
    '  162.0 tick',
    '  162.0 sleep 30',
    '  194.0 tick',
    '  194.0 sleep 30',
    '  226.0 tick',
    '  226.0 sleep 30',
    '  258.0 tick',
    '  258.0 sleep 30',
    '  290.0 tick',
    '  290.0 sleep 10',
    '  302.0 tick',
    '  302.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '  305.0 no reply in 3',
    '  305.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 1, xid)',
    '  305.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=3 exchange=1',
    '  308.0 no reply in 3',
    '  308.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 2, xid)',
    '  308.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=6 exchange=1',
    '  311.0 no reply in 3',
    '  311.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 3, xid)',
    '  311.0 role tick',
    '  311.0 log WARNING DHCP RENEW failed at T1 (3 REQUESTs, no reply) -- trying REBIND until ~t+525',
    '  311.0 sleep 10',
    '  323.0 log INFO lost CARP master for vhid 254 -- ARP nudges pause on this node',
    '  323.0 tick no-pulse -> backup',
    '  323.0 end bound=100.64.4.7 master=False',
]

STOP_IN_REBIND_SLEEP = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   34.0 tick',
    '   34.0 sleep 30',
    '   66.0 tick',
    '   66.0 sleep 30',
    '   98.0 tick',
    '   98.0 sleep 30',
    '  130.0 tick',
    '  130.0 sleep 30',
    '  162.0 tick',
    '  162.0 sleep 30',
    '  194.0 tick',
    '  194.0 sleep 30',
    '  226.0 tick',
    '  226.0 sleep 30',
    '  258.0 tick',
    '  258.0 sleep 30',
    '  290.0 tick',
    '  290.0 sleep 10',
    '  302.0 tick',
    '  302.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '  305.0 no reply in 3',
    '  305.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 1, xid)',
    '  305.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=3 exchange=1',
    '  308.0 no reply in 3',
    '  308.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 2, xid)',
    '  308.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=6 exchange=1',
    '  311.0 no reply in 3',
    '  311.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 3, xid)',
    '  311.0 role tick',
    '  311.0 log WARNING DHCP RENEW failed at T1 (3 REQUESTs, no reply) -- trying REBIND until ~t+525',
    '  311.0 sleep 10',
    '  323.0 tick no-pulse',
    '  323.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=21 exchange=1',
    '  326.0 no reply in 3',
    '  326.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 1, xid)',
    '  326.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=24 exchange=1',
    '  329.0 no reply in 3',
    '  329.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 2, xid)',
    '  329.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=27 exchange=1',
    '  332.0 no reply in 3',
    '  332.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 3, xid)',
    '  332.0 role tick',
    '  332.0 sleep 10',
    '  342.0 end bound=100.64.4.7 master=True',
]

EARLY_RENEW_ANSWERED = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '    2.0 reply ACK',
    '    2.0 log DEBUG DHCP RENEW ok 100.64.4.7 (lease=600s, expires ~t+602)',
    '    2.0 log INFO ARP nudge active: who-has 100.64.4.1 tell 100.64.4.7 (src 00:00:5e:00:01:fe) every 30s',
    '    2.0 end bound=100.64.4.7 master=True',
]

EARLY_RENEW_UNANSWERED = [
    ('    2.0 log DEBUG DHCP lease 120s; renew at T1=60s (~t+60), rebind by T2=105s (~t+105) (timing source: '
     'derived)'),
    '    2.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '    5.0 no reply in 3',
    '    5.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 1, xid)',
    '    5.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=3 exchange=1',
    '    8.0 no reply in 3',
    '    8.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 2, xid)',
    '    8.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=6 exchange=1',
    '   11.0 no reply in 3',
    '   11.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 3, xid)',
    '   11.0 role tick',
    '   11.0 log WARNING DHCP RENEW failed on the early renew (3 REQUESTs, no reply) -- trying REBIND until ~t+47',
    '   11.0 sleep 10',
    '   23.0 tick no-pulse',
    '   23.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=21 exchange=1',
    '   26.0 no reply in 3',
    '   26.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 1, xid)',
    '   26.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=24 exchange=1',
    '   29.0 no reply in 3',
    '   29.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 2, xid)',
    '   29.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=27 exchange=1',
    '   32.0 no reply in 3',
    '   32.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 3, xid)',
    '   32.0 role tick',
    '   32.0 sleep 10',
    '   44.0 tick no-pulse',
    '   44.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=42 exchange=1',
    '   47.0 no reply in 3',
    '   47.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 1, xid)',
    '   47.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=45 exchange=1',
    '   50.0 no reply in 3',
    '   50.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 2, xid)',
    '   50.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=48 exchange=1',
    '   53.0 no reply in 3',
    '   53.0 log DEBUG no DHCP ACK to REBIND of 100.64.4.7 (attempt 3, xid)',
    '   53.0 role tick',
    ('   53.0 log ERROR DHCP lease given up at the end of its REBIND window, 67s before it expires (9 REQUESTs, no '
     'reply since the renewal began) -- re-acquiring (back to DORA)'),
    '   53.0 end bound=None master=True',
]

WOKEN_AFTER_T2 = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '  574.0 tick',
    ('  574.0 log WARNING DHCP lease of 100.64.4.7 is past T2 (the loop woke late) -- one REBIND before it expires '
     '(~t+600)'),
    '  576.0 tick no-pulse',
    '  576.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '  576.0 reply ACK',
    '  576.0 log INFO DHCP REBIND ok 100.64.4.7 (lease=600s, expires ~t+1176)',
    '  576.0 log INFO ARP nudge active: who-has 100.64.4.1 tell 100.64.4.7 (src 00:00:5e:00:01:fe) every 30s',
    '  576.0 end bound=100.64.4.7 master=True',
]

WOKEN_AFTER_EXPIRY = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '  734.0 tick',
    ('  734.0 log ERROR DHCP lease expired before its renewal began (the loop woke 134s after the expiry) -- '
     're-acquiring (back to DORA)'),
    '  734.0 end bound=None master=True',
]

LEASE_TAKEN_IN_T1_SLEEP = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   32.0 end bound=100.64.4.60 master=True',
]

STOP_DURING_ROLE_POLL = [
    ('    2.0 log DEBUG DHCP lease 600s; renew at T1=300s (~t+300), rebind by T2=525s (~t+525) (timing source: '
     'derived)'),
    '    2.0 sleep 30',
    '   34.0 tick',
    '   34.0 sleep 30',
    '   66.0 tick',
    '   66.0 sleep 30',
    '   98.0 tick',
    '   98.0 sleep 30',
    '  130.0 tick',
    '  130.0 sleep 30',
    '  162.0 tick',
    '  162.0 sleep 30',
    '  194.0 tick',
    '  194.0 sleep 30',
    '  226.0 tick',
    '  226.0 sleep 30',
    '  258.0 tick',
    '  258.0 sleep 30',
    '  290.0 tick',
    '  290.0 sleep 10',
    '  302.0 tick',
    '  302.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=0 exchange=1',
    '  305.0 no reply in 3',
    '  305.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 1, xid)',
    '  305.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=3 exchange=1',
    '  308.0 no reply in 3',
    '  308.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 2, xid)',
    '  308.0 send REQUEST ciaddr=100.64.4.7 dst=255.255.255.255 flags=0x8000 secs=6 exchange=1',
    '  311.0 no reply in 3',
    '  311.0 log DEBUG no DHCP ACK to RENEW of 100.64.4.7 (attempt 3, xid)',
    '  311.0 role tick',
    '  311.0 end bound=100.64.4.7 master=True',
]
