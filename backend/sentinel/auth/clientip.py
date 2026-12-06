"""The client address used for per-client rate limits (login, demo).

X-Forwarded-For is set by whoever sent the request, so it is believed only when the
socket peer is a configured trusted proxy. Even then the list is read from the
right: each trusted proxy appends the address it saw, so the rightmost entry that
is not a trusted proxy is the real client, and anything a client prepends is ignored.
"""

import ipaddress
from collections.abc import Iterable, Sequence

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
IP = ipaddress.IPv4Address | ipaddress.IPv6Address

MAX_FORWARDED_ENTRIES = 32


def parse_networks(values: Iterable[str]) -> list[Network]:
    """Parse CIDRs ("10.0.0.0/8") or single addresses; raises ValueError otherwise."""
    return [ipaddress.ip_network(v.strip(), strict=False) for v in values]


def _ip(value: str) -> IP | None:
    value = value.strip().strip("[]").split("%", 1)[0]
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _trusted(ip: IP, trusted: Sequence[Network]) -> bool:
    return any(ip.version == n.version and ip in n for n in trusted)


def resolve_client_ip(peer: str, forwarded: Sequence[str], trusted: Sequence[Network]) -> str:
    peer_ip = _ip(peer)
    if peer_ip is None or not trusted or not _trusted(peer_ip, trusted):
        return peer
    entries = [e for header in forwarded for e in header.split(",")]
    if not entries or len(entries) > MAX_FORWARDED_ENTRIES:
        return str(peer_ip)
    for entry in reversed(entries):
        ip = _ip(entry)
        if ip is None:
            return str(peer_ip)  # malformed: do not guess
        if not _trusted(ip, trusted):
            return str(ip)
    # Every hop is a trusted proxy: the request started inside the trusted network.
    first = _ip(entries[0])
    return str(first) if first is not None else str(peer_ip)
