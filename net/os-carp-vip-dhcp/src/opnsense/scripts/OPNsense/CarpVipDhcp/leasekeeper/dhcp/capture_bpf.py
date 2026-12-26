"""The raw /dev/bpf capture backend: no packet library, FreeBSD only.

fcntl (for the ioctls) is imported defensively so the module still loads on
non-POSIX dev hosts; BpfCapture.start() reports the missing module at runtime.
"""
import contextlib
import ctypes
import errno
import logging
import os
import select
import struct
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..constants import (
    CAPTURE_THREAD_JOIN_TIMEOUT,
    DECODE_ERROR_LOG_INTERVAL,
    DHCP_CLIENT_PORT,
    DHCP_SERVER_PORT,
    ETHER_BROADCAST,
    LOGGER_NAME,
)
from ..util import RateLimit
from .codec import (
    BIOCGBLEN,
    BIOCGDLT,
    BIOCIMMEDIATE,
    BIOCPROMISC,
    BIOCSETF,
    BIOCSETIF,
    BIOCSETVLANPCP,
    BIOCSHDRCMPLT,
    CAPTURE_FILTER_BPF,
    DLT_EN10MB,
    ETHER_MIN_FRAME_LEN,
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    bpf_frames,
    decode_arp,
    decode_ether,
    decode_ipv4_bootp,
    encode_arp_request,
    encode_bootp_request,
    encode_ether,
    encode_ipv4_udp,
)
from .wire import ArpFrame, BootpFrame, OutboundDhcpMessage, deliver_guarded


LOG = logging.getLogger(LOGGER_NAME)


# The raw /dev/bpf backend drives its ioctls through fcntl, which does not
# exist on non-POSIX development hosts. Import it defensively so the module still
# loads there; BpfCapture.start() reports the missing module at runtime instead.
try:
    import fcntl as _fcntl_module

    # Typed Any: the POSIX-only stubs would flag every ioctl call on the
    # non-POSIX hosts this guard exists for.
    fcntl: Any = _fcntl_module
except ImportError:
    fcntl = None  # pylint: disable=invalid-name


@dataclass
class _ReaderGeneration:
    """One reader generation (one start()): the bpf fd, the reader thread, its stop
    signal, and the write end of its wake pipe. start() installs the whole generation
    and stop() clears it as a unit; a reader that outlives its stop() keeps its own
    fd/wake_reader copies (and its read size, a thread arg -- see BpfCapture), so
    nothing here is reused under it."""
    fd: int
    thread: threading.Thread
    stop_event: threading.Event
    wake_writer: int


class BpfCapture:  # pylint: disable=too-many-instance-attributes
    # Eight attributes: the three descriptor settings (iface, promisc, vlan_pcp), the
    # two callbacks, the reader generation, the parse-error throttle and the published
    # vlan_pcp_error. Grouping the settings would only add an indirection.
    """Capture/send on a raw /dev/bpf descriptor -- no packet library. A
    reader thread walks the bpf buffer and hands decoded backend-neutral frames
    to the Capture protocol's callbacks. FreeBSD-only (OPNsense's platform).

    Shutdown uses a self-pipe rather than a poll timeout: the reader blocks in
    select() on both the bpf fd and a wake pipe, and stop() writes one byte to
    the pipe so the reader returns at once (no periodic wakeups, no up-to-1s
    stop latency). The stop signal and the wake pipe are created fresh per
    start(), and the reader owns and closes its own bpf fd on exit, so a reader
    that outlives its stop() (e.g. stalled in a slow log write) can neither be
    revived by the next start() nor have its fd number reused underneath it.
    Every per-generation input the reader needs -- fd, wake pipe, stop signal
    AND the bpf read size -- is handed to it as a thread argument, never read
    back off the shared instance, so a concurrent restart's _configure cannot
    disturb a still-running old reader."""

    def __init__(self, iface: str, promisc: bool, on_bootp: Callable[[BootpFrame], object],
                 on_arp: Callable[[ArpFrame], object], vlan_pcp: int = 0) -> None:
        self.iface = iface
        self.promisc = promisc
        self.vlan_pcp = vlan_pcp

        # Why the VLAN priority could not be set on the current descriptor (an errno
        # name), or None. Set by _configure on the main thread, read by the heartbeat.
        self.vlan_pcp_error: str | None = None
        self._on_bootp = on_bootp
        self._on_arp = on_arp
        self._generation: _ReaderGeneration | None = None  # the current _ReaderGeneration, or None when stopped

        # Throttle the decode-error line: a bug the untrusted input can trigger
        # must not churn the log.
        self._decode_error_log = RateLimit(DECODE_ERROR_LOG_INTERVAL)

    @staticmethod
    def unavailable_reason() -> "str | None":
        """Why this backend cannot run on this host, or None if it can. The raw
        /dev/bpf backend drives its ioctls through fcntl, which exists only on
        POSIX (the daemon's platform is FreeBSD)."""
        if fcntl is None:
            return "no fcntl module on this platform (the bpf backend is FreeBSD-only)"
        return None

    def start(self) -> bool:
        """(Re)open /dev/bpf, bind + filter it to the interface, and start the
        reader thread. Returns False on any failure (the caller retries)."""
        reason = self.unavailable_reason()
        if reason is not None:
            LOG.error("bpf backend unavailable: %s", reason)
            return False
        self.stop()
        opened: list[int] = []
        step = "wake pipe"
        try:
            wake_reader, wake_writer = os.pipe()
            opened += [wake_reader, wake_writer]
            step = "open /dev/bpf"
            fd = os.open("/dev/bpf", os.O_RDWR)
            opened.append(fd)
            step = "configure"
            buflen = self._configure(fd)

            # The reader owns fd and wake_reader and closes them when it exits; buflen
            # rides along as an arg so a later start()'s _configure never rebinds the
            # read size under a still-running old reader.
            step = "reader thread"
            stop_event = threading.Event()
            thread = threading.Thread(
                target=self._read_loop, args=(fd, wake_reader, stop_event, buflen),
                name="bpf-capture", daemon=True)
            thread.start()
        except (OSError, RuntimeError) as e:   # RuntimeError: no more threads
            for descriptor in opened:
                os.close(descriptor)
            LOG.error("bpf %s failed on %s: %s", step, self.iface, e)
            return False
        self._generation = _ReaderGeneration(
            fd=fd, thread=thread, stop_event=stop_event, wake_writer=wake_writer)
        return True

    def _configure(self, fd: int) -> int:
        """Bind, tune and filter a fresh bpf descriptor; returns the kernel
        buffer size (BIOCGBLEN) the reader must request per read(2).

        BIOCSETIF (bind) has to come first -- it is what libpcap does and what
        BIOCGDLT needs -- so the filter is attached immediately after, keeping
        the window in which the descriptor would accept unfiltered traffic to a
        single ioctl."""
        # struct ifreq: the interface name in ifr_name[16] (16s) followed by the
        # 16-byte ifr_ifru union, unused here (16x pad).
        fcntl.ioctl(fd, BIOCSETIF, struct.pack("16s16x", self.iface.encode()))

        # The codec's frame offsets assume Ethernet; a PPPoE/tun WAN would make
        # both capture and injection meaningless. Fail loudly instead of leaving
        # only a "no DHCP OFFER" symptom.
        dlt = struct.unpack("I", fcntl.ioctl(fd, BIOCGDLT, b"\x00" * 4))[0]
        if dlt != DLT_EN10MB:
            raise OSError(f"{self.iface} is not Ethernet (bpf data-link type {dlt}); "
                          "the bpf backend supports Ethernet only")

        # Attach the capture filter right after the bind (and before the rest of
        # the tuning) so almost no unfiltered traffic can enter the buffer.
        program = b"".join(struct.pack("HBBI", *insn) for insn in CAPTURE_FILTER_BPF)
        program_buf = ctypes.create_string_buffer(program)   # kernel copies it during the ioctl

        # struct bpf_program is { u_int bf_len; struct bpf_insn *bf_insns; };
        # "@IQ" gives the native u_int + pointer layout on LP64.
        fcntl.ioctl(fd, BIOCSETF,
                    struct.pack("@IQ", len(CAPTURE_FILTER_BPF), ctypes.addressof(program_buf)))

        # Immediate mode: hand packets over as they arrive; the DHCP exchanges
        # wait on second-scale timeouts, so buffering a full block is not an option.
        fcntl.ioctl(fd, BIOCIMMEDIATE, struct.pack("I", 1))

        # Header-complete: our frames carry the CARP vMAC as the Ethernet source;
        # without this the kernel would overwrite it with the NIC's own MAC.
        fcntl.ioctl(fd, BIOCSHDRCMPLT, struct.pack("I", 1))

        self._set_vlan_pcp(fd)
        if self.promisc:
            fcntl.ioctl(fd, BIOCPROMISC)

        # bpf read(2) calls must request exactly the kernel buffer size.
        return struct.unpack("I", fcntl.ioctl(fd, BIOCGBLEN, b"\x00" * 4))[0]

    def _set_vlan_pcp(self, fd: int) -> None:
        """Have the kernel put the 802.1p priority (PCP) on every frame written to
        this descriptor, DHCP and ARP alike. 0 sets nothing: the VLAN device's own
        priority applies, as with bpf's own default. Outside a vlan(4) interface the
        kernel adds a priority tag with VLAN ID 0. A failure does not stop the
        capture: the frames go out without the priority, logged at ERROR on every
        descriptor open and published in vlan_pcp_error for the status banner."""
        error = None
        if self.vlan_pcp:
            try:
                fcntl.ioctl(fd, BIOCSETVLANPCP, struct.pack("I", self.vlan_pcp))
            except OSError as e:
                error = errno.errorcode.get(e.errno or 0, "error")
                LOG.error("VLAN priority %d not set on %s: %s -- DHCP and ARP are sent "
                          "without it", self.vlan_pcp, self.iface, e)
        self.vlan_pcp_error = error

    def stop(self) -> None:
        """Ask the current reader to exit and wait briefly for it. The reader
        closes its own fd, so stop() only signals and joins; a reader still
        alive after the join (stuck in a slow callback) is left to exit on its
        own -- it holds its own fd, so nothing here can be reused under it."""
        gen = self._generation
        self._generation = None
        if gen is None:
            return

        gen.stop_event.set()
        with contextlib.suppress(OSError):
            os.write(gen.wake_writer, b"\x00")   # wake the reader's select() at once
        with contextlib.suppress(OSError):
            os.close(gen.wake_writer)
        if gen.thread.is_alive():
            gen.thread.join(timeout=CAPTURE_THREAD_JOIN_TIMEOUT)
            if gen.thread.is_alive():
                LOG.warning("bpf reader did not exit within %ss -- leaving it to "
                            "finish; its fd is not reused", CAPTURE_THREAD_JOIN_TIMEOUT)

    def is_alive(self) -> bool:
        """True while the descriptor is open and the reader thread runs."""
        return self._generation is not None and self._generation.thread.is_alive()

    def _read_loop(self, fd: int, wake_reader: int, stop_event: threading.Event, buflen: int) -> None:
        """Reader thread: block in select() on the bpf fd and the wake pipe;
        stop() writes to the pipe to end the wait. Owns fd and wake_reader and
        closes both on exit, so the fd's lifetime ends exactly when this thread
        does. buflen is this generation's own read size (an arg, not read off the
        instance), so a concurrent restart cannot change it under us."""
        try:
            while not stop_event.is_set():
                try:
                    readable, _, _ = select.select([fd, wake_reader], [], [])
                except OSError as e:
                    if not stop_event.is_set():
                        LOG.warning("bpf select failed on %s -- capture thread exiting: %s", self.iface, e)
                    return
                if wake_reader in readable:      # stop() rang -- loop condition ends us
                    continue
                try:
                    data = os.read(fd, buflen)
                except (OSError, ValueError) as e:
                    if not stop_event.is_set():
                        LOG.warning("bpf read failed on %s -- capture thread exiting: %s", self.iface, e)
                    return
                for frame in bpf_frames(data):
                    self._dispatch(frame)
        finally:
            for owned_fd in (fd, wake_reader):
                with contextlib.suppress(OSError):
                    os.close(owned_fd)

    def _dispatch(self, frame: bytes) -> None:
        """Decode one captured Ethernet frame and route it by ethertype to the
        keeper callback (via deliver_guarded, so a handler failure is labelled as
        such); an 802.1Q priority tag is stripped first (see decode_ether).
        The decoders return None for malformed input, so an exception out of them is
        a bug: the frame is dropped and the error logged with its traceback, throttled."""
        decoded = None
        handler = None
        try:
            split = decode_ether(frame)
            if split is not None:
                ethertype, payload = split
                if ethertype == ETHERTYPE_ARP:
                    decoded, handler = decode_arp(payload), self._on_arp
                elif ethertype == ETHERTYPE_IPV4:
                    decoded, handler = decode_ipv4_bootp(payload), self._on_bootp
        except Exception as e:  # pylint: disable=broad-exception-caught
            # The decoders bounds-check untrusted bytes and return None for a malformed
            # frame: whatever escapes them is a bug, which may hit every frame.
            self._decode_error_log.emit(  # pyright: ignore[reportUnknownMemberType]
                LOG.warning, "bpf frame decode error -- dropping this frame: %s", e, exc_info=True)
            return

        deliver_guarded(handler, decoded)

    def _write(self, frame: bytes) -> None:
        """Inject one raw Ethernet frame on the interface. Main-thread only (the
        capture thread never sends), so reading self._generation needs no lock."""
        gen = self._generation
        if gen is None:
            raise OSError("bpf capture not started")
        os.write(gen.fd, frame)

    def send_dhcp(self, msg: OutboundDhcpMessage) -> None:
        """Send one DHCP client message (an OutboundDhcpMessage) as a raw encoded frame."""
        payload = encode_bootp_request(msg.chaddr, msg.xid, msg.ciaddr, msg.flags, msg.options, secs=msg.secs)
        dgram = encode_ipv4_udp(msg.ip_src, msg.ip_dst, DHCP_CLIENT_PORT, DHCP_SERVER_PORT, payload)
        self._write(encode_ether(msg.eth_dst, msg.eth_src, ETHERTYPE_IPV4, dgram))

    def send_arp_request(self, sender_mac: str, sender_ip: str, target_ip: str) -> None:
        """Broadcast an ARP who-has target_ip tell sender_ip from sender_mac."""
        frame = encode_ether(ETHER_BROADCAST, sender_mac, ETHERTYPE_ARP,
                             encode_arp_request(sender_mac, sender_ip, target_ip))
        self._write(frame.ljust(ETHER_MIN_FRAME_LEN, b"\x00"))  # runt guard: ARP is 42 bytes bare
