"""Network decoding for traced syscalls.

Extracts destinations from `connect`/`sendto`/`sendmsg`, socket peers from
`-yy` fd annotations, DNS queries and answers, TLS SNI, and HTTP Host/CONNECT
targets, so attempted IPs can be mapped back to domain names.
"""

from __future__ import annotations

import ipaddress
import re
import struct
from dataclasses import dataclass, field

from .strace_parser import SyscallEvent, decode_c_string, parse_fd, string_literals

# --------------------------------------------------------------------------
# Addresses
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SockAddr:
    family: str
    ip: str | None = None
    port: int | None = None
    path: str | None = None


_INET_RE = re.compile(r'sa_family=AF_INET\b.*?sin_port=htons\((\d+)\).*?sin_addr=inet_addr\("([^"]+)"\)', re.S)
_INET6_RE = re.compile(r'sa_family=AF_INET6\b.*?sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6,\s*"([^"]+)"', re.S)
_UNIX_RE = re.compile(r'sa_family=AF_UNIX\b.*?sun_path=(@?"(?:[^"\\]|\\.)*")', re.S)
_FAMILY_RE = re.compile(r"sa_family=(AF_\w+)")


def parse_sockaddr(text: str) -> SockAddr | None:
    """Parse the first sockaddr struct found in `text`."""
    m = _INET_RE.search(text)
    if m:
        return SockAddr("AF_INET", m.group(2), int(m.group(1)))
    m = _INET6_RE.search(text)
    if m:
        ip = m.group(2)
        mapped = _unmap_v4(ip)
        return SockAddr("AF_INET6" if mapped == ip else "AF_INET", mapped, int(m.group(1)))
    m = _UNIX_RE.search(text)
    if m:
        res = decode_c_string(m.group(1))
        return SockAddr("AF_UNIX", path=res[0].decode("utf-8", "replace") if res else None)
    m = _FAMILY_RE.search(text)
    if m:
        return SockAddr(m.group(1))
    return None


def _unmap_v4(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return ip


@dataclass(frozen=True)
class SocketInfo:
    proto: str
    local: tuple[str, int] | None = None
    remote: tuple[str, int] | None = None
    inode: str | None = None   # `UDP:[247]`: -yy shows only the inode when sock_diag lookups fail

    @property
    def is_inet(self) -> bool:
        return self.proto.startswith(("TCP", "UDP", "PING", "RAW", "SCTP")) or self.proto == "socket"

    @property
    def is_unix(self) -> bool:
        return self.proto.startswith("UNIX")


_ANN_RE = re.compile(r"^([A-Za-z]+(?:v6)?(?:-[A-Z]+)?|socket)(?::\[(.*)\])?$", re.S)


def _parse_endpoint(text: str) -> tuple[str, int] | None:
    text = text.strip()
    m = re.match(r"^\[([^\]]+)\]:(\d+)$", text) or re.match(r"^([0-9.]+):(\d+)$", text)
    if not m:
        return None
    return _unmap_v4(m.group(1)), int(m.group(2))


def parse_socket_annotation(ann: str | None) -> SocketInfo | None:
    """Parse `TCP:[10.0.0.2:4123->198.51.100.42:443]` style -yy annotations."""
    if not ann or ann.startswith("/"):
        return None
    m = _ANN_RE.match(ann)
    if not m:
        return None
    proto, inner = m.group(1), m.group(2) or ""
    if proto not in {"socket"} and not proto.startswith(("TCP", "UDP", "UNIX", "NETLINK", "PING", "RAW", "SCTP", "UDPLITE")):
        return None
    local = remote = None
    inode = None
    if "->" in inner:
        left, right = inner.split("->", 1)
        local, remote = _parse_endpoint(left), _parse_endpoint(right)
    elif inner.isdigit():
        inode = inner
    elif inner:
        local = _parse_endpoint(inner)
    return SocketInfo(proto, local, remote, inode)


def fd_socket(ev: SyscallEvent) -> SocketInfo | None:
    if not ev.args:
        return None
    _, ann = parse_fd(ev.args[0])
    return parse_socket_annotation(ann)


class SocketTable:
    """Remote endpoints of connected sockets, so sends without a destination still resolve.

    glibc's resolver `connect()`s its UDP socket to the nameserver and then calls
    `sendmmsg()` with `msg_name=NULL`. When strace cannot query sock_diag, -yy
    prints only `3<UDP:[247]>`, so the peer must come from the earlier connect.
    Lookups go by socket inode first (shared by threads, forks and dup'd fds),
    then by (thread group, fd) for traces without annotations.
    """

    def __init__(self) -> None:
        self.by_inode: dict[str, tuple[str, tuple[str, int]]] = {}
        self.by_fd: dict[tuple[int, str], tuple[str | None, str, tuple[str, int]]] = {}

    def opened(self, ev: SyscallEvent) -> None:
        """socket() returned a new fd: forget whatever that fd number was connected to."""
        if ev.ret is not None and ev.ret >= 0:
            self.by_fd.pop((ev.tgid, str(ev.ret)), None)

    def connected(self, ev: SyscallEvent, sock: SocketInfo | None, proto: str, peer: tuple[str, int]) -> None:
        if ev.errno not in (None, "EINPROGRESS"):
            return
        fd, _ = parse_fd(ev.args[0]) if ev.args else (None, None)
        inode = sock.inode if sock else None
        if inode:
            self.by_inode[inode] = (proto, peer)
        if fd is not None:
            self.by_fd[(ev.tgid, fd)] = (inode, proto, peer)

    def lookup(self, ev: SyscallEvent, sock: SocketInfo | None) -> tuple[str, tuple[str, int]] | None:
        if sock is not None and sock.inode and sock.inode in self.by_inode:
            return self.by_inode[sock.inode]
        fd, _ = parse_fd(ev.args[0]) if ev.args else (None, None)
        hit = self.by_fd.get((ev.tgid, fd)) if fd is not None else None
        if hit and (hit[0] is None or sock is None or sock.inode in (None, hit[0])):
            return hit[1], hit[2]
        return None


_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def classify_ip(ip: str) -> str:
    """loopback | unspecified | documentation | link_local | private | multicast | public | invalid"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if addr.is_loopback:
        return "loopback"
    if addr.is_unspecified:
        return "unspecified"
    if any(addr in net for net in _DOC_NETS):
        return "documentation"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast:
        return "multicast"
    if addr.is_private:
        return "private"
    return "public"


def normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def host_matches(host: str, patterns) -> bool:
    """Exact hostname match, or `*.example.com` matching strict subdomains."""
    host = normalize_host(host)
    for pat in patterns:
        pat = normalize_host(pat)
        if pat.startswith("*."):
            if host.endswith(pat[1:]) and host != pat[2:]:
                return True
        elif host == pat:
            return True
    return False


# --------------------------------------------------------------------------
# Payload decoders
# --------------------------------------------------------------------------


@dataclass
class DnsMessage:
    is_response: bool
    questions: list[tuple[str, int]]
    answers: list[tuple[str, int, str]]  # (owner name, type, value)


def _read_name(data: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = off
    hops = 0
    while True:
        if off >= len(data):
            raise ValueError("truncated name")
        length = data[off]
        if length == 0:
            off += 1
            if not jumped:
                end = off
            break
        if (length & 0xC0) == 0xC0:
            if off + 1 >= len(data):
                raise ValueError("truncated pointer")
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            hops += 1
            if hops > 64:
                raise ValueError("pointer loop")
            off = ptr
            continue
        if length > 63:
            raise ValueError("bad label")
        label = data[off + 1: off + 1 + length]
        if len(label) < length:
            raise ValueError("truncated label")
        labels.append(label.decode("ascii", "replace"))
        off += 1 + length
    return ".".join(labels), end


def parse_dns_message(data: bytes, tcp: bool = False) -> DnsMessage | None:
    """Decode a DNS query or response. Returns None if it does not look like DNS."""
    if tcp and len(data) >= 2 and struct.unpack("!H", data[:2])[0] == len(data) - 2:
        data = data[2:]
    if len(data) < 12:
        return None
    _id, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if qd == 0 or qd > 8 or (flags >> 11) & 0xF != 0:
        return None
    msg = DnsMessage(bool(flags & 0x8000), [], [])
    off = 12
    try:
        for _ in range(qd):
            name, off = _read_name(data, off)
            if off + 4 > len(data):
                msg.questions.append((name, 0))
                return msg
            qtype, _qclass = struct.unpack("!HH", data[off:off + 4])
            off += 4
            msg.questions.append((name, qtype))
        if msg.is_response:
            for _ in range(min(an, 64)):
                owner, off = _read_name(data, off)
                if off + 10 > len(data):
                    break
                rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
                off += 10
                rdata = data[off:off + rdlen]
                if rtype == 1 and len(rdata) == 4:
                    msg.answers.append((owner, 1, str(ipaddress.IPv4Address(rdata))))
                elif rtype == 28 and len(rdata) == 16:
                    msg.answers.append((owner, 28, str(ipaddress.IPv6Address(rdata))))
                elif rtype == 5:
                    target, _ = _read_name(data, off)
                    msg.answers.append((owner, 5, target))
                off += rdlen
    except (ValueError, struct.error, ipaddress.AddressValueError):
        pass
    return msg


def parse_tls_sni(data: bytes) -> str | None:
    """Return the server_name from a TLS ClientHello, if present."""
    try:
        if len(data) < 43 or data[0] != 0x16 or data[1] != 0x03 or data[5] != 0x01:
            return None
        p = 5 + 4 + 2 + 32
        p += 1 + data[p]
        (cs_len,) = struct.unpack("!H", data[p:p + 2])
        p += 2 + cs_len
        p += 1 + data[p]
        (ext_total,) = struct.unpack("!H", data[p:p + 2])
        p += 2
        end = min(len(data), p + ext_total)
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", data[p:p + 4])
            p += 4
            if etype == 0:
                q = p + 2
                if data[q] == 0:
                    (nlen,) = struct.unpack("!H", data[q + 1:q + 3])
                    name = data[q + 3:q + 3 + nlen]
                    if name:
                        return name.decode("ascii", "replace")
                return None
            p += elen
    except (IndexError, struct.error):
        return None
    return None


_HTTP_METHOD_RE = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS|CONNECT)\s+(\S+)\s+HTTP/[0-9.]+", re.I)
_HTTP_HOST_RE = re.compile(rb"\r?\nHost:[ \t]*([^\s:\r\n]+)", re.I)


def parse_http_target(data: bytes) -> str | None:
    """Return the destination host of a plaintext HTTP request or proxy CONNECT."""
    m = _HTTP_METHOD_RE.match(data)
    if not m:
        return None
    method, target = m.group(1).upper(), m.group(2)
    if method == b"CONNECT":
        return target.rsplit(b":", 1)[0].strip(b"[]").decode("ascii", "replace")
    um = re.match(rb"^[a-z]+://([^/:\s]+)", target, re.I)
    if um:
        return um.group(1).decode("ascii", "replace")
    hm = _HTTP_HOST_RE.search(data)
    if hm:
        return hm.group(1).decode("ascii", "replace")
    return None


# --------------------------------------------------------------------------
# Aggregation over a trace
# --------------------------------------------------------------------------


@dataclass
class Connection:
    ev: SyscallEvent
    proto: str
    ip: str
    port: int
    kind: str  # connect | sendto


@dataclass
class Payload:
    ev: SyscallEvent
    data: bytes
    remote: tuple[str, int] | None
    proto: str
    direction: str  # out | in
    dns: bool = False  # decoded as a DNS message


@dataclass
class DnsQuery:
    ev: SyscallEvent
    name: str
    qtype: int
    server: tuple[str, int] | None


@dataclass
class NetFacts:
    connections: list[Connection] = field(default_factory=list)
    payloads: list[Payload] = field(default_factory=list)
    dns_queries: list[DnsQuery] = field(default_factory=list)
    ip_names: dict[str, set[str]] = field(default_factory=dict)    # ip -> query names that resolved to it
    name_ips: dict[str, set[str]] = field(default_factory=dict)    # name -> ips
    endpoint_names: dict[tuple[str, int], set[str]] = field(default_factory=dict)  # from SNI / Host

    def names_for(self, ip: str, port: int | None = None) -> set[str]:
        names = set(self.ip_names.get(ip, set()))
        if port is not None:
            names |= self.endpoint_names.get((ip, port), set())
        return names


_OUT_CALLS = {"sendto", "sendmsg", "sendmmsg", "write", "writev"}
_IN_CALLS = {"recvfrom", "recvmsg", "read", "readv"}


def _iov_payloads(text: str) -> list[bytes]:
    """Each `iov_base="..."` in a msghdr/iovec; one payload per mmsghdr entry."""
    msgs: list[bytes] = []
    for chunk in re.split(r"\{msg_hdr=", text):
        lits = [decode_c_string(m.group(1)) for m in re.finditer(r'iov_base=("(?:[^"\\]|\\.)*"(?:\.\.\.)?)', chunk)]
        data = b"".join(r[0] for r in lits if r)
        if data:
            msgs.append(data)
    return msgs


def _record_dns(facts: NetFacts, ev: SyscallEvent, data: bytes, remote, proto: str, direction: str) -> bool:
    msg = parse_dns_message(data, tcp=proto.startswith("TCP"))
    if msg is None:
        return False
    if not msg.is_response and direction == "out":
        for name, qtype in msg.questions:
            facts.dns_queries.append(DnsQuery(ev, name.lower(), qtype, remote))
    elif msg.is_response:
        qnames = {q[0].lower() for q in msg.questions}
        aliases = set(qnames)
        for owner, rtype, value in msg.answers:
            if rtype == 5:
                aliases.add(value.lower())
        for owner, rtype, value in msg.answers:
            if rtype in (1, 28):
                for n in qnames | {owner.lower()}:
                    facts.ip_names.setdefault(value, set()).add(n)
                    facts.name_ips.setdefault(n, set()).add(value)
    return True


def extract_network(events: list[SyscallEvent]) -> NetFacts:
    facts = NetFacts()
    sockets = SocketTable()
    for ev in events:
        name = ev.name
        if name == "socket":
            sockets.opened(ev)
            continue
        if name == "connect" and len(ev.args) >= 2:
            addr = parse_sockaddr(ev.args[1])
            if addr and addr.ip is not None and addr.port is not None:
                sock = fd_socket(ev)
                proto = sock.proto if sock else ("TCP" if addr.family == "AF_INET" else "TCPv6")
                facts.connections.append(Connection(ev, proto, addr.ip, addr.port, "connect"))
                sockets.connected(ev, sock, proto, (addr.ip, addr.port))
            continue
        if name not in _OUT_CALLS and name not in _IN_CALLS:
            continue
        sock = fd_socket(ev)
        if sock is not None and sock.is_unix:
            continue
        known = sockets.lookup(ev, sock) if sock is None or sock.remote is None else None
        if name in {"write", "writev", "read", "readv"} and (sock is None or not sock.is_inet) and known is None:
            continue
        direction = "out" if name in _OUT_CALLS else "in"
        proto = sock.proto if sock else (known[0] if known else "socket")
        remote = sock.remote if sock and sock.remote else (known[1] if known else None)
        explicit = None
        if name in {"sendto", "recvfrom"} and len(ev.args) >= 5:
            explicit = parse_sockaddr(ev.args[4])
        elif name in {"sendmsg", "recvmsg"} and len(ev.args) >= 2 and "msg_name={" in ev.args[1]:
            explicit = parse_sockaddr(ev.args[1].split("msg_iov", 1)[0])
        if explicit and explicit.family == "AF_UNIX":
            continue
        if explicit and explicit.ip is not None:
            remote = (explicit.ip, explicit.port or 0)
            if direction == "out" and name in {"sendto", "sendmsg"}:
                facts.connections.append(Connection(ev, proto, explicit.ip, explicit.port or 0, "sendto"))
        if name in {"sendmsg", "sendmmsg", "recvmsg", "writev", "readv"}:
            datas = _iov_payloads(" ".join(ev.args[1:2]))
            if name == "writev" and datas:
                datas = [b"".join(datas)]
        else:
            datas = [s for s in string_literals(ev.args[1])] if len(ev.args) >= 2 else []
        for data in datas:
            payload = Payload(ev, data, remote, proto, direction)
            facts.payloads.append(payload)
            if remote and remote[1] == 53:
                payload.dns = _record_dns(facts, ev, data, remote, proto, direction)
            elif remote is None and proto.startswith(("UDP", "socket")):
                # Unknown peer (connect not traced): a strictly valid DNS message is still a DNS packet.
                payload.dns = _record_dns(facts, ev, data, None, proto, direction)
            if direction == "out" and remote:
                sni = parse_tls_sni(data)
                host = sni or parse_http_target(data)
                if host:
                    facts.endpoint_names.setdefault(remote, set()).add(normalize_host(host))
    return facts
