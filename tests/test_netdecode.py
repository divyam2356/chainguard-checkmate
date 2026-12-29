import struct
import unittest

import _bootstrap  # noqa: F401
from canarycage.netdecode import (
    classify_ip,
    extract_network,
    host_matches,
    parse_dns_message,
    parse_http_target,
    parse_sockaddr,
    parse_socket_annotation,
    parse_tls_sni,
)
from canarycage.strace_parser import parse_trace


def dns_query(name: str, qtype: int = 1) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def dns_answer(name: str, ip: bytes) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    return hdr + q + struct.pack("!HH", 1, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip


def strace_escape(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 and chr(b) not in '"\\' else f"\\x{b:02x}" for b in data)


class AddressTests(unittest.TestCase):
    def test_sockaddr_inet(self):
        a = parse_sockaddr('{sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("198.51.100.42")}')
        self.assertEqual((a.family, a.ip, a.port), ("AF_INET", "198.51.100.42", 443))

    def test_sockaddr_inet6_and_mapped(self):
        a = parse_sockaddr('{sa_family=AF_INET6, sin6_port=htons(80), sin6_flowinfo=htonl(0), '
                           'inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), sin6_scope_id=0}')
        self.assertEqual((a.ip, a.port), ("2001:db8::1", 80))
        m = parse_sockaddr('{sa_family=AF_INET6, sin6_port=htons(443), inet_pton(AF_INET6, "::ffff:1.2.3.4", &sin6_addr)}')
        self.assertEqual(m.ip, "1.2.3.4")

    def test_sockaddr_unix(self):
        a = parse_sockaddr('{sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}')
        self.assertEqual((a.family, a.path), ("AF_UNIX", "/var/run/nscd/socket"))

    def test_socket_annotations(self):
        s = parse_socket_annotation("TCP:[10.0.0.2:41234->198.51.100.42:443]")
        self.assertEqual(s.remote, ("198.51.100.42", 443))
        s6 = parse_socket_annotation("TCPv6:[[::1]:5000->[2001:db8::2]:443]")
        self.assertEqual(s6.remote, ("2001:db8::2", 443))
        self.assertTrue(parse_socket_annotation("UNIX-STREAM:[123->456]").is_unix)
        self.assertIsNone(parse_socket_annotation("/etc/passwd"))

    def test_classify(self):
        self.assertEqual(classify_ip("127.0.0.1"), "loopback")
        self.assertEqual(classify_ip("::1"), "loopback")
        self.assertEqual(classify_ip("198.51.100.42"), "documentation")
        self.assertEqual(classify_ip("169.254.169.254"), "link_local")
        self.assertEqual(classify_ip("10.1.2.3"), "private")
        self.assertEqual(classify_ip("104.16.1.34"), "public")

    def test_host_matches(self):
        self.assertTrue(host_matches("Registry.npmjs.org.", ["registry.npmjs.org"]))
        self.assertTrue(host_matches("a.b.example.com", ["*.example.com"]))
        self.assertFalse(host_matches("example.com", ["*.example.com"]))
        self.assertFalse(host_matches("registry.npmjs.org.evil.com", ["registry.npmjs.org"]))


class PayloadTests(unittest.TestCase):
    def test_dns_query_and_answer(self):
        q = parse_dns_message(dns_query("registry.npmjs.org"))
        self.assertFalse(q.is_response)
        self.assertEqual(q.questions, [("registry.npmjs.org", 1)])
        a = parse_dns_message(dns_answer("pypi.org", b"\x97\x65\x00\xdf"))
        self.assertEqual(a.answers, [("pypi.org", 1, "151.101.0.223")])

    def test_dns_tcp_length_prefix(self):
        raw = dns_query("x.example")
        msg = parse_dns_message(struct.pack("!H", len(raw)) + raw, tcp=True)
        self.assertEqual(msg.questions[0][0], "x.example")

    def test_not_dns(self):
        self.assertIsNone(parse_dns_message(b"GET / HTTP/1.1\r\n"))

    def test_tls_sni(self):
        sni = b"evil.example"
        ext = struct.pack("!HH", 0, len(sni) + 5) + struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni
        body = b"\x03\x03" + b"R" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
        hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
        rec = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
        self.assertEqual(parse_tls_sni(rec), "evil.example")
        self.assertIsNone(parse_tls_sni(b"\x17\x03\x03\x00\x10"))

    def test_http_targets(self):
        self.assertEqual(parse_http_target(b"CONNECT c2.example:443 HTTP/1.1\r\nHost: c2.example\r\n\r\n"), "c2.example")
        self.assertEqual(parse_http_target(b"POST /x HTTP/1.1\r\nUser-Agent: a\r\nHost: drop.example:8080\r\n\r\n"), "drop.example")
        self.assertEqual(parse_http_target(b"GET http://abs.example/p HTTP/1.1\r\n\r\n"), "abs.example")
        self.assertIsNone(parse_http_target(b"\x16\x03\x01"))


class ExtractTests(unittest.TestCase):
    def test_glibc_244_sendmmsg_a_and_aaaa_to_resolver(self):
        """Live VM: glibc 2.44 on aarch64 sends A+AAAA in one sendmmsg on a connected UDP socket."""
        qa, q6 = strace_escape(dns_query("c2.evil.example", 1)), strace_escape(dns_query("c2.evil.example", 28))
        ans = strace_escape(dns_answer("c2.evil.example", b"\xc6\x33\x64\x2a"))
        sock = "3<UDP:[10.0.2.15:43120->10.0.2.3:53]>"
        lines = [
            '7  socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 3<UDP:[551]>',
            '7  connect(3<UDP:[551]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.2.3")}, 16) = 0',
            f'7  sendmmsg({sock}, [{{msg_hdr={{msg_name=NULL, msg_namelen=0, msg_iov=[{{iov_base="{qa}", iov_len=33}}], '
            f'msg_iovlen=1, msg_controllen=0, msg_flags=0}}, msg_len=33}}, {{msg_hdr={{msg_name=NULL, msg_namelen=0, '
            f'msg_iov=[{{iov_base="{q6}", iov_len=33}}], msg_iovlen=1, msg_controllen=0, msg_flags=0}}, msg_len=33}}], '
            '2, MSG_NOSIGNAL) = 2',
            f'7  recvfrom({sock}, "{ans}", 2048, 0, {{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.2.3")}}, [28 => 16]) = 49',
            '7  connect(4<TCP:[219]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("198.51.100.42")}, 16) = -1 EINPROGRESS (Operation now in progress)',
        ]
        facts = extract_network(parse_trace(lines, "import", "/").events)
        self.assertEqual([(q.name, q.qtype, q.server) for q in facts.dns_queries],
                         [("c2.evil.example", 1, ("10.0.2.3", 53)), ("c2.evil.example", 28, ("10.0.2.3", 53))])
        self.assertEqual(facts.names_for("198.51.100.42"), {"c2.evil.example"})
        tcp = [c for c in facts.connections if c.port == 443]
        self.assertEqual((tcp[0].ip, tcp[0].ev.ret, tcp[0].ev.errno), ("198.51.100.42", -1, "EINPROGRESS"))

    def test_sendmmsg_is_traced(self):
        from canarycage.sandbox import STRACE_SYSCALLS
        self.assertIn("sendmmsg", STRACE_SYSCALLS)

    def test_dns_map_and_unix_ignored(self):
        q = strace_escape(dns_query("evil.example"))
        a = strace_escape(dns_answer("evil.example", b"\xcb\x00\x71\x05"))
        lines = [
            '5  connect(3<UNIX-STREAM:[1]>, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT (No such file or directory)',
            f'5  sendto(4<UDP:[10.0.0.2:1->10.0.0.1:53]>, "{q}", 30, MSG_NOSIGNAL, NULL, 0) = 30',
            f'5  recvfrom(4<UDP:[10.0.0.2:1->10.0.0.1:53]>, "{a}", 2048, 0, {{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.0.1")}}, [28 => 16]) = 46',
            '5  connect(6<TCP:[9]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("203.0.113.5")}, 16) = -1 EINPROGRESS (Operation now in progress)',
        ]
        facts = extract_network(parse_trace(lines, "import", "/").events)
        self.assertEqual([c.ip for c in facts.connections], ["203.0.113.5"])
        self.assertEqual(facts.dns_queries[0].name, "evil.example")
        self.assertEqual(facts.names_for("203.0.113.5"), {"evil.example"})


if __name__ == "__main__":
    unittest.main()
