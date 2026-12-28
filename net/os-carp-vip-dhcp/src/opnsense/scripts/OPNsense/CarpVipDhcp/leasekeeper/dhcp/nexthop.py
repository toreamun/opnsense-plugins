"""The question for the MAC of the next hop towards the DHCP server, asked with ARP before a RENEW
that goes to the server itself. The keeper asks on its main thread, and the reply comes on the
capture thread."""
import threading

from ..constants import NEXT_HOP_ARP_TIMEOUT, ArpOp
from ..util import plausible_next_hop_mac
from .capture_bpf import BpfCapture


class NextHopQuery:
    """One question at a time. The answer carries its question: a reply that the capture thread
    took to an earlier one may be stored late."""

    def __init__(self, capture: BpfCapture, chaddr):
        self._capture = capture
        self._chaddr = chaddr
        self._question = None      # the (sender, target) addresses the reply must have; None: nothing is asked
        self._answer = None        # (question, MAC)
        self._answered = threading.Event()

    def ask(self, own_ip, next_hop):
        """The MAC of next_hop, or None when it does not answer in time. Raises what the capture
        raises when the request cannot be sent."""
        question = (next_hop, own_ip)
        self._answer = None
        self._answered.clear()
        self._question = question
        try:
            self._capture.send_arp_request(self._chaddr, own_ip, next_hop)
            self._answered.wait(NEXT_HOP_ARP_TIMEOUT)
        finally:
            self._question = None

        answered, mac = self._answer or (None, None)
        return mac if answered == question else None

    def on_arp_reply(self, frame):
        """Take the MAC from the reply to the open question; any other ARP reply is none of its
        business. Capture thread."""
        question = (frame.sender_ip, frame.target_ip)
        if frame.op != ArpOp.REPLY or question != self._question:
            return
        if not plausible_next_hop_mac(frame.sender_mac, self._chaddr):
            return
        self._answer = (question, frame.sender_mac)
        self._answered.set()
