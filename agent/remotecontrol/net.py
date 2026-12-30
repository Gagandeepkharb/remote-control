"""Dual-stack UDP sockets and address helpers (IPv4 and IPv6)."""
from __future__ import annotations

import ipaddress
import socket
import sys
from typing import Optional, Tuple

Addr = Tuple[str, int]


def _v4(host: str) -> Optional[ipaddress.IPv4Address]:
    try:
        return ipaddress.IPv4Address(host)
    except ValueError:
        return None


def _v6(host: str) -> Optional[ipaddress.IPv6Address]:
    try:
        return ipaddress.IPv6Address(host.strip("[]"))
    except ValueError:
        return None


def is_ipv6(host: str) -> bool:
    """True for an IPv6 address literal (brackets are allowed)."""
    return _v6(host) is not None


def format_hostport(host: str, port: int) -> str:
    """'host:port', with brackets around an IPv6 address."""
    host = str(host).strip("[]")
    if is_ipv6(host):
        return f"[{host}]:{int(port)}"
    return f"{host}:{int(port)}"


def normalize_addr(addr) -> Addr:
    """(host, port) with an IPv4-mapped IPv6 address as plain IPv4 text."""
    host = str(addr[0])
    ip = _v6(host)
    if ip is not None and ip.ipv4_mapped is not None:
        host = str(ip.ipv4_mapped)
    return (host, int(addr[1]))


def resolve_host(host: str, port: int) -> Addr:
    """Resolve a host name or address to a numeric (host, port) pair.

    IPv4 is preferred when a name has both A and AAAA records, as before.
    An IPv6 literal, or a name with only AAAA records, gives an IPv6 address.
    """
    host = str(host).strip("[]")
    if _v4(host) is not None or _v6(host) is not None:
        return (host, int(port))
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_DGRAM)
    except OSError:
        return (host, int(port))
    for family in (socket.AF_INET, socket.AF_INET6):
        for fam, _type, _proto, _name, sockaddr in infos:
            if fam == family:
                return (str(sockaddr[0]), int(sockaddr[1]))
    return (host, int(port))


class UDPSocket:
    """UDP socket that sends to IPv4 and IPv6 addresses.

    With IPv6 it wraps one AF_INET6 socket with IPV6_V6ONLY=0. IPv4 targets
    go out as IPv4-mapped IPv6 (::ffff:a.b.c.d). Mapped senders come back as
    plain IPv4 text, so callers always see plain (host, port) pairs.
    Without IPv6 it wraps an AF_INET socket as before.
    """

    def __init__(self, sock: socket.socket, dual: bool):
        self._sock = sock
        self.dual = dual

    def _target(self, addr):
        host = str(addr[0]).strip("[]")
        port = int(addr[1])
        if not self.dual:
            return (host, port)
        ip6 = _v6(host)
        if ip6 is not None:
            return (str(ip6), port)
        ip4 = _v4(host)
        if ip4 is not None:
            return ("::ffff:" + str(ip4), port)
        host, port = resolve_host(host, port)
        if _v4(host) is not None:
            return ("::ffff:" + host, port)
        return (host, port)

    def sendto(self, data, addr):
        return self._sock.sendto(data, self._target(addr))

    def recvfrom(self, bufsize):
        data, addr = self._sock.recvfrom(bufsize)
        return data, normalize_addr(addr)

    def getsockname(self):
        return normalize_addr(self._sock.getsockname())

    def __getattr__(self, name):
        return getattr(self._sock, name)


def _bind_host(bind: str, dual: bool) -> str:
    host = (bind or "0.0.0.0").strip().strip("[]")
    if not dual:
        if host == "::":
            return "0.0.0.0"
        return host
    if host in ("", "0.0.0.0", "::"):
        return "::"
    ip4 = _v4(host)
    if ip4 is not None:
        return "::ffff:" + str(ip4)
    return host


def _common_options(sock: socket.socket, *, buffers: bool, exclusive: bool) -> None:
    if exclusive and sys.platform == "win32":
        sock.setsockopt(
            socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", -5), 1
        )
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if sys.platform == "win32" and hasattr(socket, "SIO_UDP_CONNRESET"):
        try:
            sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except OSError:
            pass
    if buffers:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        except OSError:
            pass


def open_udp(
    bind: str = "0.0.0.0",
    port: int = 0,
    *,
    buffers: bool = False,
    exclusive: bool = False,
) -> UDPSocket:
    """Open and bind a UDP socket. Tries dual-stack IPv6 first."""
    bind = bind or "0.0.0.0"
    first_error: Optional[OSError] = None
    if socket.has_ipv6:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
            _common_options(sock, buffers=buffers, exclusive=exclusive)
            sock.bind((_bind_host(bind, True), int(port)))
            return UDPSocket(sock, True)
        except OSError as exc:
            first_error = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            if is_ipv6(bind):
                raise
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        _common_options(sock, buffers=buffers, exclusive=exclusive)
        sock.bind((_bind_host(bind, False), int(port)))
    except OSError:
        try:
            sock.close()
        except OSError:
            pass
        if first_error is not None:
            raise first_error
        raise
    return UDPSocket(sock, False)
