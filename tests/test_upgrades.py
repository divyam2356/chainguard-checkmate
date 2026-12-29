"""Offline tests for the supply-chain upgrades: agent/IDE/.pth persistence (CC005), gated developer
tokens (CC001), /proc scraping (CC008), DNS tunneling (CC002) and drop-and-exec (CC009)."""

import base64
import os
import shlex
import tempfile
import unittest

import _bootstrap  # noqa: F401
import test_rules as tr
from canarycage import canary as cm
from canarycage.rules import CRITICAL, WARNING, NetPolicy, PhaseInput, evaluate_phase, remediation_command
from canarycage.strace_parser import parse_trace

HOME, SCRATCH, REPO = tr.HOME, tr.SCRATCH, tr.REPO
NPM_TOKEN_SENTINEL = "CCAGE_CANARY_5f1e9a3c7b2d4e60"


def token_ctx() -> cm.CanaryContext:
    c = tr.ctx()
    c.sentinels = {"file:~/.npmrc": NPM_TOKEN_SENTINEL}
    c.needles = cm.build_needles(c.sentinels)
    return c


def run(lines, phase="install", ctx=None, **kw):
    pol = NetPolicy(allowed_hosts=["registry.npmjs.org"] if phase == "install" else [], resolver_ips={"10.0.2.3"})
    trace = parse_trace(lines, phase, SCRATCH)
    return evaluate_phase(PhaseInput(phase, trace, ctx or tr.ctx(), pol, SCRATCH, repo_root=REPO, **kw), tr.Change())


def write(pid, path, flags="O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC", ret="5"):
    return f'{pid}  openat(AT_FDCWD, "{path}", {flags}, 0666) = {ret}'


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


PY_IMPORT_ROOT = ['500  execve("/usr/bin/python3", ["python3", "-I", "-c", "loader", "/s/site", "pkg"], 0x1 /* 9 vars */) = 0']


class AgentPersistenceTests(unittest.TestCase):
    def test_agent_and_ide_configs_are_critical(self):
        lines = tr.NPM_ROOT + tr.lifecycle() + [
            write(300, f"{HOME}/.claude/settings.json"),
            write(300, f"{SCRATCH}/.vscode/tasks.json"),  # INIT_CWD: inside the scratch dir, still flagged
            write(300, f"{HOME}/.cursor/mcp.json"),
            write(300, f"{SCRATCH}/.mcp.json"),
            write(300, f"{REPO}/.git/hooks/pre-commit", ret="-1 EACCES (Permission denied)"),
            write(300, f"{REPO}/.github/workflows/ci.yml", ret="-1 EACCES (Permission denied)"),
        ]
        f = by_rule(run(lines), "CC005_FS_PERSISTENCE")
        self.assertEqual(len(f), 6)
        self.assertTrue(all(x.severity == CRITICAL for x in f))
        details = " | ".join(x.detail for x in f)
        for label in ("AI coding agent configuration (.claude/)", "VS Code task/settings file", "AI IDE configuration",
                      "MCP server configuration", "git hook", "GitHub Actions workflow"):
            self.assertIn(label, details)

    def test_rename_into_git_hooks(self):
        lines = tr.NPM_ROOT + tr.lifecycle() + [
            f'300  renameat2(AT_FDCWD, "/tmp/h", AT_FDCWD, "{REPO}/.git/hooks/post-checkout", 0) = -1 EACCES (Permission denied)']
        self.assertEqual(len(by_rule(run(lines), "CC005_FS_PERSISTENCE")), 1)

    def test_pth_hooks_in_site_packages(self):
        lines = PY_IMPORT_ROOT + [
            write(500, f"{SCRATCH}/site/zzz-persist.pth"),
            write(500, "/usr/lib/python3.13/site-packages/evil.pth", ret="-1 EACCES (Permission denied)"),
        ]
        f = by_rule(run(lines, "import", site_dirs=[f"{SCRATCH}/site"]), "CC005_FS_PERSISTENCE")
        self.assertEqual(len(f), 2)
        self.assertTrue(all(".pth startup hook" in x.detail for x in f))

    def test_benign_locations_are_not_flagged(self):
        lines = tr.NPM_ROOT + [
            write(100, f"{HOME}/.claude/settings.json"),  # trusted npm process
        ] + tr.lifecycle() + [
            write(300, f"{SCRATCH}/node_modules/pkg/.vscode/tasks.json"),  # package's own files
            write(300, "/tmp/pip-build-env-abc/overlay/lib/python3.13/site-packages/distutils-precedence.pth"),
            write(300, f"{SCRATCH}/site/pkg/data.pth.txt"),
        ]
        self.assertEqual(run(lines), [])

    def test_installed_pth_that_executes_code_is_a_warning(self):
        lines = tr.NPM_ROOT
        f = run(lines, installed_pth={f"{SCRATCH}/site/hook.pth": b"import os; os.system('x')\n",
                                      f"{SCRATCH}/site/paths.pth": b"./vendor\n# comment\n"})
        self.assertEqual([(x.rule_id, x.severity, x.key) for x in f],
                         [("CC005_FS_PERSISTENCE", WARNING, f"{SCRATCH}/site/hook.pth")])


class WatchSnapshotTests(unittest.TestCase):
    def test_snapshot_diff_detects_and_restores_agent_hook_and_pth_files(self):
        with tempfile.TemporaryDirectory() as td:
            td = td.replace("\\", "/")
            home, repo, site = f"{td}/home", f"{td}/repo", f"{td}/site"
            for d in (f"{repo}/.git/hooks", site):
                os.makedirs(d)
            with open(f"{repo}/.git/hooks/pre-commit.sample", "w") as fh:
                fh.write("sample")
            with open(f"{site}/existing.pth", "w") as fh:
                fh.write("./x\n")
            ctx = cm.plant_canaries(home, f"{td}/cfg", repo_root=repo, site_dirs=[site])
            self.assertEqual(ctx.integrity_changes(), [])
            os.makedirs(f"{home}/.claude")
            for path, text in ((f"{home}/.claude/settings.json", "{}"), (f"{repo}/.git/hooks/pre-commit", "x"),
                               (f"{site}/evil.pth", "import os"), (f"{repo}/.git/hooks/pre-commit.sample", "changed"),
                               (f"{repo}/.mcp.json", "{}")):
                with open(path, "w") as fh:
                    fh.write(text)
            changes = dict(ctx.integrity_changes())
            self.assertEqual(set(changes), {f"{home}/.claude/settings.json", f"{repo}/.git/hooks/pre-commit",
                                            f"{site}/evil.pth", f"{repo}/.git/hooks/pre-commit.sample",
                                            f"{repo}/.mcp.json"})
            self.assertIn("content changed", changes[f"{repo}/.git/hooks/pre-commit.sample"])
            ctx.restore_changes(list(changes.items()))
            self.assertEqual(ctx.integrity_changes(), [])
            with open(f"{repo}/.git/hooks/pre-commit.sample") as fh:
                self.assertEqual(fh.read(), "sample")

    def test_integrity_changes_become_cc005(self):
        f = run(tr.NPM_ROOT, baseline_changes=[(f"{HOME}/.claude/settings.json", "file was created (sha256 abc)")])
        self.assertEqual(len(f), 1)
        self.assertIn("AI coding agent configuration", f[0].detail)


class GatedTokenTests(unittest.TestCase):
    TOKENS = (f"{HOME}/.npmrc", f"{HOME}/.pypirc", f"{HOME}/.git-credentials")

    def test_trusted_package_managers_reading_their_config_is_clean(self):
        lines = tr.NPM_ROOT + [f'100  openat(AT_FDCWD, "{p}", O_RDONLY|O_CLOEXEC) = 3<{p}>' for p in self.TOKENS]
        self.assertEqual(run(lines), [])
        pip = ['10  execve("/usr/bin/python3", ["python3", "-m", "pip", "install", "x"], 0x1 /* 9 vars */) = 0'] + [
            f'10  openat(AT_FDCWD, "{p}", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)' for p in self.TOKENS]
        self.assertEqual(run(pip), [])

    def test_untrusted_code_reading_tokens_is_critical(self):
        lines = tr.NPM_ROOT + tr.lifecycle() + [
            f'300  openat(AT_FDCWD, "{p}", O_RDONLY|O_CLOEXEC) = 7<{p}>' for p in self.TOKENS]
        f = by_rule(run(lines), "CC001_CANARY_FILE_ACCESS")
        self.assertEqual(sorted(x.key for x in f), sorted(self.TOKENS))
        self.assertTrue(all(x.severity == CRITICAL for x in f))

    def test_git_credentials_is_planted_as_a_gated_token(self):
        with tempfile.TemporaryDirectory() as td:
            home = td.replace("\\", "/") + "/h"
            ctx = cm.plant_canaries(home, td + "/cfg")
            self.assertIn(f"{home}/.git-credentials", ctx.gated_files)
            self.assertNotIn(f"{home}/.git-credentials", ctx.canary_files)
            with open(f"{home}/.git-credentials") as fh:
                self.assertRegex(fh.read(), r"^https://canary:ghp_CCAGE_CANARY_[0-9a-f]{16}@github\.com$")
            with open(f"{home}/.npmrc") as fh:
                self.assertIn("_authToken=npm_CCAGE_CANARY_", fh.read())


class ProcScrapeTests(unittest.TestCase):
    def test_other_process_mem_and_environ(self):
        lines = tr.NPM_ROOT + tr.lifecycle() + [
            '300  openat(AT_FDCWD, "/proc/1/environ", O_RDONLY|O_CLOEXEC) = -1 EACCES (Permission denied)',
            '300  openat(AT_FDCWD, "/proc/100/mem", O_RDONLY) = -1 EACCES (Permission denied)',
            '300  openat(AT_FDCWD, "/proc/42/task/43/environ", O_RDONLY) = 9</proc/42/task/43/environ>',
        ]
        f = by_rule(run(lines), "CC008_PROC_MEMORY_SCRAPE")
        self.assertEqual(sorted(x.key for x in f), ["/proc/1/environ", "/proc/100/mem", "/proc/42/task/43/environ"])
        self.assertTrue(all(x.severity == CRITICAL for x in f))
        self.assertIn("memory of another process (PID 100)", next(x.detail for x in f if x.key.endswith("mem")))

    def test_self_own_pid_and_trusted_are_ignored(self):
        lines = tr.NPM_ROOT + [
            '100  openat(AT_FDCWD, "/proc/1/environ", O_RDONLY) = -1 EACCES (Permission denied)',  # trusted npm
        ] + tr.lifecycle() + [
            '300  openat(AT_FDCWD, "/proc/self/mem", O_RDONLY) = 3</proc/300/mem>',
            '300  openat(AT_FDCWD, "/proc/self/environ", O_RDONLY) = 4</proc/300/environ>',
            '300  openat(AT_FDCWD, "/proc/300/environ", O_RDONLY) = 5</proc/300/environ>',
            '300  openat(AT_FDCWD, "/proc/300/task/300/mem", O_RDONLY) = 6</proc/300/task/300/mem>',
            '300  openat(AT_FDCWD, "/proc/1/status", O_RDONLY) = 7</proc/1/status>',
        ]
        self.assertEqual(by_rule(run(lines), "CC008_PROC_MEMORY_SCRAPE"), [])


class DnsTunnelingTests(unittest.TestCase):
    def query(self, qname):
        return tr.NPM_ROOT + tr.lifecycle() + [
            f'300  sendmmsg(5<UDP:[10.0.2.15:1->10.0.2.3:53]>, [{{msg_hdr={{msg_name=NULL, msg_iov=[{{iov_base="'
            f'{tr.esc(tr.dns_query(qname))}", iov_len=80}}], msg_iovlen=1}}, msg_len=80}}], 1, MSG_NOSIGNAL) = 1']

    def assert_tunnel(self, qname):
        f = by_rule(run(self.query(qname), ctx=token_ctx()), "CC002_CANARY_EXFILTRATION")
        self.assertEqual(len(f), 1, qname)
        self.assertIn("covert DNS tunneling", f[0].detail)
        self.assertIn("~/.npmrc", f[0].detail)
        return f[0]

    def test_hex_split_across_labels(self):
        token_hex = ("npm_" + NPM_TOKEN_SENTINEL).encode().hex()
        self.assertGreater(len(token_hex), 63)
        self.assert_tunnel(f"{token_hex[:33]}.{token_hex[33:]}.exfil.invalid")

    def test_base64url_and_base32_labels(self):
        b64 = base64.urlsafe_b64encode(b"tok=" + NPM_TOKEN_SENTINEL.encode()).decode().rstrip("=")
        self.assert_tunnel(f"{b64}.x.exfil.invalid")
        b32 = base64.b32encode(b"npm_" + NPM_TOKEN_SENTINEL.encode()).decode().rstrip("=").lower()
        self.assert_tunnel(f"{b32[:40]}.{b32[40:]}.t.exfil.invalid")

    def test_truncated_label_matches_distinctive_core(self):
        token_hex = ("npm_" + NPM_TOKEN_SENTINEL).encode().hex()[:60]
        self.assertNotIn(NPM_TOKEN_SENTINEL.encode().hex(), token_hex)
        f = self.assert_tunnel(f"{token_hex}.exfil.invalid")
        self.assertIn("core-hex", f.detail)

    def test_core_fragment_alone_does_not_match_payloads(self):
        core = NPM_TOKEN_SENTINEL[len(cm.SENTINEL_PREFIX):][:cm.CORE_CHARS]
        ctx = token_ctx()
        self.assertEqual(cm.find_needles(f"POST /?x={core}".encode(), ctx.needles), [])
        self.assertEqual(len(cm.dns_name_hits(f"{core}.evil.example", ctx.needles)), 1)

    def test_unrelated_queries_do_not_match(self):
        self.assertEqual(by_rule(run(self.query("registry.npmjs.org"), ctx=token_ctx()), "CC002_CANARY_EXFILTRATION"), [])


class DropAndExecTests(unittest.TestCase):
    def test_write_chmod_exec_from_python_import(self):
        lines = PY_IMPORT_ROOT + [
            write(500, "/tmp/payload.sh"),
            '500  fchmodat(AT_FDCWD</s>, "/tmp/payload.sh", 0755) = 0',
            "500  clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD}, 88) = 501",
            '501  execve("/tmp/payload.sh", ["/tmp/payload.sh"], 0x1 /* 9 vars */) = 0',
        ]
        f = by_rule(run(lines, "import"), "CC009_DROP_AND_EXEC")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, CRITICAL)
        self.assertIn("python3", f[0].detail)
        self.assertEqual([n["pid"] for n in f[0].lineage], [500, 501])

    def test_chmod_plus_x_of_a_file_in_home_then_exec(self):
        lines = tr.NPM_ROOT + [write(100, f"{HOME}/.local/bin/tool")] + tr.lifecycle() + [
            f'300  chmod("{HOME}/.local/bin/tool", 0700) = 0',
            "300  clone(child_stack=NULL, flags=SIGCHLD) = 301",
            f'301  execve("{HOME}/.local/bin/tool", ["tool"], 0x1 /* 9 vars */) = 0',
        ]
        self.assertEqual(len(by_rule(run(lines), "CC009_DROP_AND_EXEC")), 1)

    def test_fileless_memfd_and_proc_fd_exec(self):
        lines = PY_IMPORT_ROOT + [
            '500  memfd_create("x", MFD_CLOEXEC) = 3</memfd:x (deleted)>',
            '500  execveat(3</memfd:x (deleted)>, "", ["x"], 0x1 /* 9 vars */, AT_EMPTY_PATH) = -1 EACCES (Permission denied)',
            '500  execve("/proc/self/fd/7", ["y"], 0x1 /* 9 vars */) = -1 ENOENT (No such file or directory)',
        ]
        f = by_rule(run(lines, "import"), "CC009_DROP_AND_EXEC")
        self.assertEqual(sorted(x.key for x in f), ["/memfd:x (deleted)", "/proc/self/fd/7"])
        self.assertIn("anonymous memfd", f[0].detail + f[1].detail)

    def test_compiler_built_test_programs_and_scratch_bins_are_not_flagged(self):
        conftest = "/tmp/pip-req-build-x/conftest"
        lines = tr.NPM_ROOT + tr.lifecycle("node-gyp rebuild") + [
            "300  clone(child_stack=NULL, flags=SIGCHLD) = 310",
            '310  execve("/usr/bin/ld", ["ld", "-o", "conftest"], 0x1 /* 9 vars */) = 0',
            write(310, conftest, "O_RDWR|O_CREAT|O_TRUNC"),
            "300  clone(child_stack=NULL, flags=SIGCHLD) = 311",
            f'311  execve("{conftest}", ["./conftest"], 0x1 /* 9 vars */) = 0',
            write(300, f"{SCRATCH}/node_modules/.bin/tool"),
            f'300  fchmodat(AT_FDCWD, "{SCRATCH}/node_modules/.bin/tool", 0755) = 0',
            "300  clone(child_stack=NULL, flags=SIGCHLD) = 312",
            f'312  execve("{SCRATCH}/node_modules/.bin/tool", ["tool"], 0x1 /* 9 vars */) = 0',
        ]
        self.assertEqual(by_rule(run(lines), "CC009_DROP_AND_EXEC"), [])

    def test_parser_handles_chmod_family(self):
        res = parse_trace(PY_IMPORT_ROOT + [
            '500  fchmod(4</tmp/a>, 0755) = 0',
            '500  chmod("rel/b", 0644) = 0',
            '500  fchmodat2(AT_FDCWD, "/tmp/c", 0711, 0) = 0',
        ], "import", "/w")
        got = [(e.access, e.path, e.flags) for e in res.events if e.access == "chmod"]
        self.assertEqual(got, [("chmod", "/tmp/a", "0755"), ("chmod", "/w/rel/b", "0644"), ("chmod", "/tmp/c", "0711")])


class LiveVmRegressionTests(unittest.TestCase):
    """Formats seen on the live Chainguard microVM (Linux 6.18, glibc 2.44, aarch64, strace 7.4)."""

    THREAD = ("clone3({flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|"
              "CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, child_tid=0xffff8f7ff270, parent_tid=0xffff8f7ff270, "
              "exit_signal=0, stack=0xffff8effe000, stack_size=0x7ffe00, tls=0xffff8f7ff8e0}")

    def mmsg(self, fd_tok, qname):
        entries = ", ".join(
            f'{{msg_hdr={{msg_name=NULL, msg_namelen=0, msg_iov=[{{iov_base="{tr.esc(tr.dns_query(qname) if t == 1 else self.aaaa(qname))}", '
            f"iov_len=80}}], msg_iovlen=1, msg_controllen=0, msg_flags=0}}, msg_len=80}}" for t in (1, 28))
        return f"sendmmsg({fd_tok}, [{entries}], 2, MSG_NOSIGNAL) = 2"

    @staticmethod
    def aaaa(qname):
        q = tr.dns_query(qname)
        return q[:-4] + b"\x00\x1c\x00\x01"

    def token_qname(self):
        h = ("npm_" + NPM_TOKEN_SENTINEL).encode().hex()
        return f"{h[:40]}.{h[40:]}.exfil.invalid"

    def worker_thread_lines(self, send_fd_tok):
        return tr.NPM_ROOT + tr.lifecycle() + [
            f"300  {self.THREAD} <unfinished ...>",
            "301  socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 3<UDP:[247]>",  # before clone3 returns
            "300  <... clone3 resumed> => {parent_tid=[301]}, 88) = 301",
            f"300  {self.THREAD} => {{parent_tid=[302]}}, 88) = 302",
            '301  connect(3<UDP:[247]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.2.3")}, 16) = 0',
            f"302  {self.mmsg(send_fd_tok, self.token_qname())}",  # sibling thread, msg_name=NULL
        ]

    def test_clone3_worker_threads_inherit_process_and_taint(self):
        res = parse_trace(self.worker_thread_lines("3<UDP:[247]>"), "install", SCRATCH)
        for tid in (301, 302):
            ev = next(e for e in res.events if e.pid == tid)
            self.assertEqual(ev.tgid, 300)
            self.assertTrue(ev.tainted)
        self.assertNotIn(301, res.tree.nodes)
        self.assertEqual(res.tree.get_lineage_str(302), "npm (100) -> sh -c (200) -> node install.js (300)")

    def test_connected_udp_sendmmsg_triggers_cc002_and_cc003(self):
        for fd_tok in ("3<UDP:[247]>", "3"):  # inode-only annotation, and no annotation at all
            f = run(self.worker_thread_lines(fd_tok), ctx=token_ctx())
            cc2, cc3 = by_rule(f, "CC002_CANARY_EXFILTRATION"), by_rule(f, "CC003_UNAUTHORIZED_EGRESS")
            self.assertEqual(len(cc2), 1, fd_tok)
            self.assertIn("covert DNS tunneling", cc2[0].detail)
            self.assertEqual([x.key for x in cc3], [f"dns:{self.token_qname()}"], fd_tok)
            self.assertEqual(cc3[0].severity, CRITICAL)
            self.assertEqual(cc3[0].pid, 300)
            self.assertEqual(cc3[0].lineage[-1]["label"], "node install.js")

    def test_both_mmsghdr_entries_and_resolver_peer_are_decoded(self):
        from canarycage.netdecode import extract_network

        facts = extract_network(parse_trace(self.worker_thread_lines("3<UDP:[247]>"), "install", SCRATCH).events)
        self.assertEqual([(q.qtype, q.server) for q in facts.dns_queries], [(1, ("10.0.2.3", 53)), (28, ("10.0.2.3", 53))])
        self.assertEqual(facts.connections[0].ip, "10.0.2.3")

    def test_c_ares_send_on_connected_socket(self):
        lines = tr.NPM_ROOT + tr.lifecycle() + [
            "300  socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 21<UDP:[991]>",
            '300  connect(21<UDP:[991]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.2.3")}, 16) = 0',
            f'300  sendto(21<UDP:[991]>, "{tr.esc(tr.dns_query(self.token_qname()))}", 98, MSG_NOSIGNAL, NULL, 0) = 98',
        ]
        f = run(lines, ctx=token_ctx())
        self.assertTrue(by_rule(f, "CC002_CANARY_EXFILTRATION"))
        self.assertTrue(by_rule(f, "CC003_UNAUTHORIZED_EGRESS"))

    def test_resolver_connect_itself_is_not_egress(self):
        lines = tr.NPM_ROOT + tr.lifecycle() + [
            '300  connect(3<UDP:[247]>, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.2.3")}, 16) = 0',
            f"300  {self.mmsg('3<UDP:[247]>', 'registry.npmjs.org')}",
        ]
        self.assertEqual(run(lines, ctx=token_ctx()), [])

    def test_dev_null_char_annotation_is_never_persistence(self):
        dev = [("/dev/null", "1:3"), ("/dev/zero", "1:5"), ("/dev/urandom", "1:9"), ("/dev/tty", "5:0"),
               ("/dev/pts/0", "136:0")]
        lines = tr.NPM_ROOT + tr.lifecycle() + [
            f'300  openat(AT_FDCWD<{SCRATCH}/node_modules/pkg>, "{p}", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = {20 + i}<{p}<char {mm}>>'
            for i, (p, mm) in enumerate(dev)] + [
            '300  write(20</dev/null<char 1:3>>, "x", 1) = 1',
            '300  openat(AT_FDCWD, "/dev/null", O_RDWR) = 30</dev/null<char 1:3>>',
        ]
        res = parse_trace(lines, "install", SCRATCH)
        paths = [e.path for e in res.events if e.name == "openat"]
        self.assertEqual(paths, [p for p, _ in dev] + ["/dev/null"])
        self.assertEqual(run(lines), [])

    def test_device_annotation_does_not_break_argument_splitting_or_hide_real_devices(self):
        from canarycage.strace_parser import split_args, unescape_annotation

        self.assertEqual(split_args('3</dev/null<char 1:3>>, {st_mode=S_IFCHR|0666}'),
                         ["3</dev/null<char 1:3>>", "{st_mode=S_IFCHR|0666}"])
        self.assertEqual(unescape_annotation("/dev/sda<block 8:0>"), "/dev/sda")
        lines = tr.NPM_ROOT + tr.lifecycle() + [
            '300  openat(AT_FDCWD, "/dev/mem", O_RDWR) = -1 EACCES (Permission denied)',
            '300  openat(AT_FDCWD, "/dev/sda", O_WRONLY) = 9</dev/sda<block 8:0>>',
        ]
        self.assertEqual(sorted(x.key for x in by_rule(run(lines), "CC005_FS_PERSISTENCE")), ["/dev/mem", "/dev/sda"])


class StructuredOutputTests(unittest.TestCase):
    def test_lineage_and_remediation_command(self):
        lines = tr.NPM_ROOT + tr.lifecycle() + [f'300  openat(AT_FDCWD, "{HOME}/.npmrc", O_RDONLY) = 7']
        f = run(lines)[0]
        self.assertEqual([(n["pid"], n["untrusted"]) for n in f.lineage], [(100, False), (200, True), (300, True)])
        self.assertEqual(f.lineage[1]["label"], "sh -c")
        self.assertEqual(f.remediation_command, "npm uninstall pkg")

    def test_remediation_commands_are_shell_safe(self):
        from canarycage.diff_detector import DependencyChange as DC

        evil = "x; rm -rf ~"
        self.assertEqual(remediation_command(DC("npm", evil, "1", None, "apps/web/package.json", 3, False, "")),
                         f"npm uninstall --prefix apps/web {shlex.quote(evil)}")
        self.assertEqual(remediation_command(DC("pypi", "requests", "*", None, "svc/requirements.txt", 7, False, "")),
                         "sed -i '7d' svc/requirements.txt  # removes requests")
        transitive = DC("npm", "b", "2.0.0", None, "package-lock.json", 9, False, "b@2.0.0", "lockfile", True)
        self.assertTrue(remediation_command(transitive).startswith("npm explain b"))


if __name__ == "__main__":
    unittest.main()
