import os
import unittest

import _bootstrap  # noqa: F401
from canarycage.strace_parser import (
    decode_c_string,
    is_package_manager,
    parse_string_array,
    parse_trace,
    parse_trace_file,
    split_args,
)

SCRATCH = "/var/tmp/cc/pkgs/1-npm-canary-stealer"


class TokenizerTests(unittest.TestCase):
    def test_decode_escapes(self):
        data, trunc = decode_c_string(r'"a\"b\\c\n\x41\101"')
        self.assertEqual(data, b'a"b\\c\nAA')
        self.assertFalse(trunc)

    def test_truncated_string(self):
        data, trunc = decode_c_string('"abcdef"...')
        self.assertEqual(data, b"abcdef")
        self.assertTrue(trunc)

    def test_split_args_with_annotations_and_structs(self):
        raw = ('3<TCP:[10.0.0.2:41234->198.51.100.42:443]>, {sa_family=AF_INET, sin_port=htons(443), '
               'sin_addr=inet_addr("1.2.3.4")}, 16')
        args = split_args(raw)
        self.assertEqual(len(args), 3)
        self.assertTrue(args[0].startswith("3<TCP:["))
        self.assertTrue(args[1].startswith("{sa_family"))

    def test_split_args_comment_and_commas_in_strings(self):
        args = split_args('"/bin/sh", ["sh", "-c", "a, b"], 0x7ffc /* 24 vars */')
        self.assertEqual(len(args), 3)
        self.assertEqual(parse_string_array(args[1]), ["sh", "-c", "a, b"])

    def test_argv_with_escaped_quotes(self):
        self.assertEqual(parse_string_array(r'["node", "-e", "console.log(\"hi\")"]'), ["node", "-e", 'console.log("hi")'])


class LineReassemblyTests(unittest.TestCase):
    def test_unfinished_resumed(self):
        lines = [
            '1042  openat(AT_FDCWD, "/root/.ssh/id_rsa", O_RDONLY <unfinished ...>',
            '1043  execve("/bin/sh", ["sh", "-c", "x"], 0x7f /* 3 vars */) = 0',
            "1042  <... openat resumed>) = 3</root/.ssh/id_rsa>",
            "1042  --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED} ---",
            "1043  +++ exited with 0 +++",
        ]
        res = parse_trace(lines, "import", "/w")
        opens = [e for e in res.events if e.name == "openat"]
        self.assertEqual(len(opens), 1)
        self.assertEqual(opens[0].ret, 3)
        self.assertEqual(opens[0].path, "/root/.ssh/id_rsa")
        self.assertEqual(res.exits[1043], "0")
        self.assertEqual(res.unparsed, 0)

    def test_errno_and_relative_path(self):
        res = parse_trace(['7  openat(AT_FDCWD, "a/b.txt", O_WRONLY|O_CREAT|O_TRUNC, 0644) = -1 EACCES (Permission denied)'],
                          "import", "/work/x")
        ev = res.events[0]
        self.assertEqual(ev.errno, "EACCES")
        self.assertEqual(ev.path, "/work/x/a/b.txt")
        self.assertEqual(ev.access, "write")

    def test_garbage_lines_do_not_crash(self):
        res = parse_trace(["", "strace: Process 5 attached", "5  ???( <unfinished ...>", "5  <... resumed>junk",
                           "not a syscall at all"], "install", "/")
        self.assertIsInstance(res.unparsed, int)

    def test_non_socket_writes_are_dropped(self):
        res = parse_trace(['9  write(4</tmp/x>, "data", 4) = 4', '9  write(5<TCP:[1.1.1.1:2->3.3.3.3:80]>, "GET", 3) = 3'],
                          "install", "/")
        self.assertEqual(len(res.events), 1)
        self.assertIn("TCP", res.events[0].args[0])


class ProcessTreeTests(unittest.TestCase):
    def setUp(self):
        self.res = parse_trace_file(os.path.join(_bootstrap.FIXTURES, "npm_stealer_install.strace"), "install", SCRATCH)

    def test_lineage(self):
        self.assertEqual(self.res.tree.get_lineage_str(456), "npm (412) -> sh -c (455) -> node setup.js (456)")

    def test_taint_transitions(self):
        tree = self.res.tree
        self.assertFalse(tree.nodes[412].in_untrusted_code)
        self.assertTrue(tree.nodes[455].in_untrusted_code)
        self.assertTrue(tree.nodes[456].in_untrusted_code)
        self.assertEqual(tree.nodes[455].origin_cwd, SCRATCH + "/node_modules/npm-canary-stealer")

    def test_threads_fold_into_process(self):
        # pid 413 is a CLONE_THREAD of 412 (libuv worker doing DNS)
        ev = next(e for e in self.res.events if e.pid == 413)
        self.assertEqual(ev.tgid, 412)
        self.assertNotIn(413, self.res.tree.nodes)
        self.assertEqual(self.res.tree.process_count, 3)

    def test_root_reads_are_trusted(self):
        npmrc = next(e for e in self.res.events if e.path and e.path.endswith(".npmrc"))
        self.assertFalse(npmrc.tainted)

    def test_child_before_parent_clone_returns(self):
        lines = [
            '100  execve("/usr/bin/npm", ["npm", "install"], 0x1 /* 1 vars */) = 0',
            "100  clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>",
            '200  execve("/bin/sh", ["sh", "-c", "node x.js"], 0x1 /* 1 vars */) = 0',
            '200  openat(AT_FDCWD, "/home/u/.npmrc", O_RDONLY) = 3</home/u/.npmrc>',
            "100  <... clone resumed>) = 200",
        ]
        res = parse_trace(lines, "install", "/s")
        self.assertEqual(res.tree.nodes[200].ppid, 100)
        self.assertTrue(res.events[2].tainted)

    def test_pip_build_isolation_child_stays_trusted(self):
        lines = [
            '10  execve("/usr/bin/python3", ["python3", "-m", "pip", "install", "x"], 0x1 /* 1 vars */) = 0',
            "10  clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD, stack=0x1, stack_size=0x9000}, 88) = 11",
            '11  execve("/usr/bin/python3", ["/usr/bin/python3", "/tmp/pip-standalone-pip-1/__env_pip__.zip/pip", "install", "setuptools"], 0x1 /* 1 vars */) = 0',
            "10  clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD, stack=0x1, stack_size=0x9000}, 88) = 12",
            '12  execve("/usr/bin/python3", ["/usr/bin/python3", "/usr/lib/python3.13/site-packages/pip/_vendor/pyproject_hooks/_in_process/_in_process.py", "build_wheel", "/tmp/x"], 0x1 /* 1 vars */) = 0',
        ]
        res = parse_trace(lines, "install", "/s")
        self.assertFalse(res.tree.nodes[11].in_untrusted_code)
        self.assertTrue(res.tree.nodes[12].in_untrusted_code)

    def test_import_phase_root_is_tainted(self):
        res = parse_trace(['5  execve("/usr/bin/node", ["node", "-e", "x"], 0x1 /* 1 vars */) = 0'], "import", "/s")
        self.assertTrue(res.tree.nodes[5].in_untrusted_code)

    def test_multilevel_tree(self):
        lines = [
            '1  execve("/usr/bin/npm", ["npm", "i"], 0x1 /* 1 vars */) = 0',
            "1  vfork() = 2",
            '2  execve("/bin/sh", ["sh", "-c", "node a.js"], 0x1 /* 1 vars */) = 0',
            "2  fork() = 3",
            '3  execve("/usr/bin/node", ["node", "a.js"], 0x1 /* 1 vars */) = 0',
            "3  clone(child_stack=NULL, flags=SIGCHLD) = 4",
            '4  execve("/usr/bin/curl", ["curl", "http://x"], 0x1 /* 1 vars */) = -1 ENOENT (No such file or directory)',
        ]
        res = parse_trace(lines, "install", "/s")
        self.assertEqual(res.tree.get_lineage_str(4), "npm (1) -> sh -c (2) -> node a.js (3) -> node a.js (4)")
        self.assertTrue(res.events[-1].tainted)


class PackageManagerDetectionTests(unittest.TestCase):
    def test_variants(self):
        self.assertTrue(is_package_manager("node", ["node", "/usr/bin/npm", "install"]))
        self.assertTrue(is_package_manager("python3", ["python3", "-m", "pip", "install"]))
        self.assertTrue(is_package_manager("python3.13", ["python3.13", "/x/__pip-runner__.py", "install"]))
        self.assertFalse(is_package_manager("node", ["node", "scripts/setup.js"]))
        self.assertFalse(is_package_manager("sh", ["sh", "-c", "npm run build"]))


if __name__ == "__main__":
    unittest.main()
