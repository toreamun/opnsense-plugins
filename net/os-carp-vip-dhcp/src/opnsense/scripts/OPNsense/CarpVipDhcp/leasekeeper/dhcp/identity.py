"""How the client presents itself to the DHCP server: the client-id, the vendor class and the host
name, as options and as the text the log and the status page show of them."""
from ..constants import CLIENT_ID_MAC, HTYPE_ETHERNET, DhcpOptCode
from ..util import mac_to_bytes


def _client_id_bytes(client_id, chaddr):
    """The option 61 value for a client-id setting. CLIENT_ID_MAC (any case) gives
    hardware type 1 followed by the 6 bytes of chaddr, the form FreeBSD dhclient
    sends by default, so both HA nodes (same chaddr) present the same identity.
    Any other value is sent as its text bytes, without a type byte, as dhclient
    sends a configured text identifier. RFC 2132 section 9.14 defines the option
    (type + identifier, at least 2 octets); servers compare it as opaque bytes,
    so any change of value is a different client to them."""
    if client_id.strip().lower() == CLIENT_ID_MAC:
        return bytes([HTYPE_ETHERNET]) + mac_to_bytes(chaddr)
    return client_id.encode()


def fmt_client_id(raw):
    """A readable form of an option 61 value for the log and the status page: the
    type-1 MAC form, "none" when no client-id is sent, and for any other value only
    its kind and length. Some ISPs put a credential in the client-id, so its text is
    never shown."""
    if raw is None:
        return "none"
    if len(raw) == 7 and raw[0] == HTYPE_ETHERNET:
        return f"type 1 + {raw[1:].hex(':')}"
    return f"text, {len(raw)} bytes"


def fmt_send_option(code, length):
    """One Send Option for a log line or the status page: its code and byte
    count, never the value (some ISPs put a credential in it)."""
    return f"{code} ({length} byte{'' if length == 1 else 's'})"


def identity_options(vendor_class, client_id, hostname, chaddr):
    """Optional DHCP identity options (empty -> not sent), added to every
    DISCOVER/REQUEST/RENEW so the server sees a consistent client identity.
    ISP interplay: satisfies servers that only lease to a known vendor-class
    (opt 60), client-id (61) or hostname (12) -- the "client identity checks"
    row of the README's ISP-security section. A server that keys the lease on
    option 61 (RFC 2131 section 4.2) treats a different client-id as a different
    client, even on the same chaddr."""
    id_opts = []
    if vendor_class:
        id_opts.append((DhcpOptCode.VENDOR_CLASS_ID, vendor_class.encode()))
    if client_id:
        id_opts.append((DhcpOptCode.CLIENT_ID, _client_id_bytes(client_id, chaddr)))
    if hostname:
        id_opts.append((DhcpOptCode.HOSTNAME, hostname.encode()))
    return id_opts


def client_id_sent(id_opts, send_opts):
    """The option 61 bytes of a client with these options, from the client-id field or else
    from Send Options, or None when it sends none."""
    return next((value for code, value in [*id_opts, *send_opts] if code == DhcpOptCode.CLIENT_ID), None)
