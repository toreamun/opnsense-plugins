"""The BPF capture backend: VLAN priority, the read loop, the parse-error throttle."""
# pylint: disable=protected-access, missing-function-docstring
import errno
import os
import select
import struct
import types

from keeper_helpers import _keeper


def test_read_loop_uses_its_own_buflen_arg(lk, monkeypatch):
    # The bpf read size is the reader thread's own arg, not shared instance state, so
    # a concurrent restart cannot rebind it under an old reader. Guard it: os.read is
    # called with the arg buflen (reintroducing self._buflen would fail this).
    cap = lk.BpfCapture("eth0", False, lambda _f: None, lambda _f: None)
    reads = []
    monkeypatch.setattr(select, "select", lambda r, _w, _x: ([r[0]], [], []))   # bpf fd readable

    def _fake_read(_fd, n):
        reads.append(n)
        raise OSError("stop the loop after one read")
    monkeypatch.setattr(os, "read", _fake_read)
    monkeypatch.setattr(os, "close", lambda _fd: None)   # fd / wake_reader are fakes here
    stop = types.SimpleNamespace(is_set=lambda: False)
    cap._read_loop(fd=11, wake_reader=12, stop_event=stop, buflen=9000)
    assert reads == [9000]


def _bpf_ioctls(lk, monkeypatch, fail_req=None):
    """Patch capture_bpf's fcntl with an ioctl recorder; returns the list of
    (request, argument) calls. fail_req raises EINVAL for that request."""
    from leasekeeper import capture_bpf  # pylint: disable=import-outside-toplevel
    calls = []

    def _ioctl(_fd, req, arg=None):
        calls.append((req, arg))
        if req == fail_req:
            raise OSError(errno.EINVAL, "Invalid argument")
        if req == lk.BIOCGDLT:
            return struct.pack("I", lk.DLT_EN10MB)
        if req == lk.BIOCGBLEN:
            return struct.pack("I", 4096)
        return 0
    monkeypatch.setattr(capture_bpf, "fcntl", types.SimpleNamespace(ioctl=_ioctl))
    return calls


def test_bpf_sets_the_vlan_priority_on_each_descriptor(lk, monkeypatch):
    calls = _bpf_ioctls(lk, monkeypatch)
    cap = lk.BpfCapture("vlan832", False, lambda _f: None, lambda _f: None, vlan_pcp=6)
    assert cap._configure(5) == 4096
    assert (lk.BIOCSETVLANPCP, struct.pack("I", 6)) in calls
    assert cap.vlan_pcp_error is None


def test_bpf_vlan_priority_zero_sets_nothing(lk, monkeypatch):
    # 0 (Disabled and Best Effort) leaves the priority to the VLAN device, like
    # bpf's own default.
    calls = _bpf_ioctls(lk, monkeypatch)
    cap = lk.BpfCapture("vlan832", False, lambda _f: None, lambda _f: None, vlan_pcp=0)
    cap._configure(5)
    assert lk.BIOCSETVLANPCP not in [req for req, _arg in calls]


def test_bpf_vlan_priority_failure_keeps_the_capture(lk, monkeypatch, caplog):
    # An environment error must not stop DHCP: send without the priority, log it
    # and publish it for the banner; a later descriptor that takes it clears it.
    _bpf_ioctls(lk, monkeypatch, fail_req=lk.BIOCSETVLANPCP)
    cap = lk.BpfCapture("vlan832", False, lambda _f: None, lambda _f: None, vlan_pcp=6)
    assert cap._configure(5) == 4096
    assert cap.vlan_pcp_error == "EINVAL"
    assert "VLAN priority 6 not set on vlan832" in caplog.text
    _bpf_ioctls(lk, monkeypatch)    # the next descriptor takes the priority
    cap._configure(6)
    assert cap.vlan_pcp_error is None


def test_backend_unavailable_reason_contract(lk, monkeypatch):
    # bpf: a reason when fcntl is missing (non-POSIX), None when present.
    monkeypatch.setattr("leasekeeper.capture_bpf.fcntl", None)
    assert lk.BpfCapture.unavailable_reason() is not None
    monkeypatch.setattr("leasekeeper.capture_bpf.fcntl", object())
    assert lk.BpfCapture.unavailable_reason() is None


# ---- capture backend ----


def test_keeper_uses_bpf_capture(lk):
    # The raw /dev/bpf backend is the sole capture backend the keeper wires up.
    assert isinstance(_keeper(lk)._capture, lk.BpfCapture)


def test_parse_error_storm_collapses_to_one_debug_line(lk, monkeypatch, caplog):
    # a storm of malformed frames must collapse to one throttled DEBUG line that
    # reports how many it hid, not one line per frame (log-churn / spoof-storm guard).
    def boom(*_a):
        raise ValueError("boom")
    monkeypatch.setattr("leasekeeper.capture_bpf._decode_arp", boom)
    now = {"t": 100.0}
    monkeypatch.setattr(lk.time, "monotonic", lambda: now["t"])
    cap = lk.BpfCapture("eth0", False, lambda f: None, lambda f: None)
    frame = b"\x00" * 12 + b"\x08\x06" + b"\x00" * 30   # ARP ethertype, long enough to dispatch
    with caplog.at_level("DEBUG", logger="lease-keeper"):
        for _ in range(5):
            cap._dispatch(frame)
        assert len([r for r in caplog.records if "bpf frame parse error" in r.getMessage()]) == 1
        now["t"] += lk.PARSE_ERROR_LOG_INTERVAL + 1
        cap._dispatch(frame)
    lines = [r for r in caplog.records if "bpf frame parse error" in r.getMessage()]
    assert len(lines) == 2
    assert "more suppressed" in lines[1].getMessage()   # the suffix reports the hidden count
