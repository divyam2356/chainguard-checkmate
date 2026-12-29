import os
import tarfile
import tempfile
import unittest

import _bootstrap  # noqa: F401
from canarycage import sandbox as sb


class BuilderTests(unittest.TestCase):
    def test_strace_command(self):
        caps = sb.StraceCaps("/usr/bin/strace", seccomp_bpf=True, kill_on_exit=True, user_ok=True)
        cmd = sb.build_strace_cmd(caps, "/t/x.strace", ["npm", "install", "x"], "canarycage")
        self.assertEqual(cmd[:7], ["/usr/bin/strace", "-f", "-yy", "-x", "-q", "-s", "2048"])
        trace_arg = cmd[cmd.index("-e") + 1]
        self.assertTrue(trace_arg.startswith("trace=?execve"))
        self.assertTrue(all(s.startswith("?") for s in trace_arg[6:].split(",")))
        self.assertIn("--seccomp-bpf", cmd)
        self.assertEqual(cmd[cmd.index("-u") + 1], "canarycage")
        self.assertEqual(cmd[-4:], ["--", "npm", "install", "x"])
        plain = sb.build_strace_cmd(sb.StraceCaps("strace"), "/t", ["true"], "canarycage")
        self.assertNotIn("-u", plain)
        self.assertNotIn("--seccomp-bpf", plain)

    def test_env_is_minimal_and_carries_canaries_and_certs(self):
        parent = {"PATH": "/usr/bin", "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
                  "NODE_EXTRA_CA_CERTS": "/etc/ssl/certs/ca-certificates.crt", "SECRET_FROM_CI": "x", "PYTHONPATH": "/evil"}
        env = sb.build_env("/home/canarycage", {"AWS_SECRET_ACCESS_KEY": "CCAGE_CANARY_1"}, "npm", "/s", "/c/npmrc",
                           "/c/pip.conf", "run1", "canarycage", parent)
        self.assertEqual(env["HOME"], "/home/canarycage")
        self.assertEqual(env["NPM_CONFIG_USERCONFIG"], "/c/npmrc")
        self.assertEqual(env["AWS_SECRET_ACCESS_KEY"], "CCAGE_CANARY_1")
        self.assertIn("NODE_EXTRA_CA_CERTS", env)
        self.assertNotIn("SECRET_FROM_CI", env)
        self.assertNotIn("PYTHONPATH", env)
        self.assertEqual(env[sb.RUN_MARKER_VAR], "run1")
        py = sb.build_env("/h", {}, "pypi", "/s", "/c/n", "/c/p", "r", "u", parent)
        self.assertEqual(py["PIP_CONFIG_FILE"], "/c/p")

    def test_install_and_import_commands_never_interpolate_names(self):
        evil = "x'); require('child_process').execSync('id"
        cmd = sb.node_import_cmd("node", "/s", evil)
        self.assertEqual(cmd[-1], evil)
        self.assertNotIn(evil, cmd[2])
        py = sb.python_import_cmd("python3", "/s/site", ["mod"])
        self.assertEqual(py[:3], ["python3", "-I", "-c"])
        self.assertEqual(py[-2:], ["/s/site", "mod"])
        self.assertIn("--ignore-scripts=false", sb.npm_install_cmd("npm", "/t.tgz"))
        self.assertEqual(sb.pip_install_cmd("python3", "/s/site", "six")[-3:], ["--target", "/s/site", "six"])

    def test_npm_command_forces_lifecycle_scripts(self):
        cmd = sb.npm_install_cmd("npm", "/t.tgz", 11)
        for flag in ("--ignore-scripts=false", "--install-links", "--foreground-scripts"):
            self.assertIn(flag, cmd)
        self.assertNotIn("--dangerously-allow-all-scripts", cmd)
        self.assertEqual(cmd[-1], "/t.tgz")
        npm12 = sb.npm_install_cmd("npm", "/t.tgz", 12)
        self.assertIn("--dangerously-allow-all-scripts", npm12)
        self.assertEqual(npm12[-1], "/t.tgz")
        self.assertEqual((sb.parse_major("11.6.2"), sb.parse_major("v12.0.0"), sb.parse_major("")), (11, 12, None))
        env = sb.build_env("/h", {}, "npm", "/s", "/c/n", "/c/p", "r", "u", {"PATH": "/usr/bin"})
        self.assertEqual(env["npm_config_ignore_scripts"], "false")
        self.assertEqual(env["npm_config_install_links"], "true")
        self.assertEqual(env["npm_config_dangerously_allow_all_scripts"], "true")

    def test_declared_install_scripts(self):
        with tempfile.TemporaryDirectory() as td:
            def pkg(rel, data, extra=()):
                d = os.path.join(td, *rel.split("/"))
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, "package.json"), "w") as fh:
                    fh.write(data)
                for f in extra:
                    open(os.path.join(d, f), "w").close()
            pkg("node_modules/plain", '{"name": "plain", "scripts": {"test": "x"}}')
            pkg("node_modules/evil", '{"name": "evil", "scripts": {"postinstall": "node s.js"}}')
            pkg("node_modules/@sc/native", '{"name": "@sc/native"}', ["binding.gyp"])
            pkg("node_modules/evil/node_modules/deep", '{"name": "deep", "scripts": {"preinstall": "sh x"}}')
            found = sb.declared_install_scripts(td)
        self.assertEqual(sorted(found), ["@sc/native (install (implicit node-gyp))", "deep (preinstall)",
                                         "evil (postinstall)"])
        self.assertEqual(sb.declared_install_scripts(os.path.join(td, "missing")), [])

    def test_skipped_scripts_are_a_scanner_error(self):
        from canarycage.reporter import PackageResult, PhaseRun

        with tempfile.TemporaryDirectory() as td:
            d = os.path.join(td, "node_modules", "evil")
            os.makedirs(d)
            with open(os.path.join(d, "package.json"), "w") as fh:
                fh.write('{"name": "evil", "scripts": {"postinstall": "node s.js"}}')
            res = PackageResult(None)
            sb._verify_scripts_ran(PhaseRun("install", exit_code=0, process_count=1, untrusted_processes=0), td, res)
            self.assertEqual(len(res.scanner_errors), 1)
            self.assertIn("evil (postinstall)", res.scanner_errors[0])
            self.assertEqual(res.verdict, "ERROR")
            ok = PackageResult(None)
            sb._verify_scripts_ran(PhaseRun("install", exit_code=0, process_count=3, untrusted_processes=2), td, ok)
            self.assertEqual(ok.scanner_errors, [])

    def test_output_tail_masks_sentinels(self):
        tail = sb._tail(b"a\nleak CCAGE_CANARY_0123456789abcdef\n" + b"x" * 500)
        self.assertNotIn("0123456789abcdef", tail)
        self.assertIn("CCAGE_CANARY_<masked>", tail)
        self.assertLessEqual(max(len(line) for line in tail.splitlines()), 240)

    def test_pack_npm_dir(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "pkg")
            os.makedirs(os.path.join(src, "node_modules", "dep"))
            os.makedirs(os.path.join(src, "dist"))
            with open(os.path.join(src, "package.json"), "w") as fh:
                fh.write('{"name": "@scope/my-pkg", "version": "1.0.0"}')
            for rel in ("index.js", "dist/a.js", "node_modules/dep/x.js"):
                with open(os.path.join(src, *rel.split("/")), "w") as fh:
                    fh.write("1")
            tgz, name = sb.pack_npm_dir(src, os.path.join(td, "out"))
            self.assertEqual(name, "@scope/my-pkg")
            with tarfile.open(tgz) as tf:
                names = set(tf.getnames())
        self.assertIn("package/package.json", names)
        self.assertIn("package/dist/a.js", names)
        self.assertFalse(any("node_modules" in n for n in names))

    def test_discover_python_modules(self):
        with tempfile.TemporaryDirectory() as td:
            di = os.path.join(td, "My_Dist-1.0.dist-info")
            os.makedirs(di)
            with open(os.path.join(di, "RECORD"), "w") as fh:
                fh.write("mydist/__init__.py,,\nmydist/sub/x.py,,\n_private.py,,\nMy_Dist-1.0.dist-info/RECORD,,\n")
            self.assertEqual(sb.discover_python_modules(td, "my-dist"), ["mydist"])
            with open(os.path.join(di, "top_level.txt"), "w") as fh:
                fh.write("alpha\nbeta\n")
            self.assertEqual(sb.discover_python_modules(td, "my.dist"), ["alpha", "beta"])
            self.assertEqual(sb.discover_python_modules(os.path.join(td, "missing"), "x"), [])

    def test_script_resolver(self):
        with tempfile.TemporaryDirectory() as td:
            pkg = os.path.join(td, "node_modules", "evil")
            os.makedirs(pkg)
            with open(os.path.join(pkg, "package.json"), "w") as fh:
                fh.write('{"name": "evil", "scripts": {"postinstall": "node scripts/setup.js"}}')
            resolve = sb.make_script_resolver(td)
            self.assertEqual(resolve(pkg, ["sh", "-c", "node scripts/setup.js"]), ("evil", "postinstall"))
            self.assertIsNone(resolve(os.path.dirname(td), ["sh", "-c", "x"]))

    def test_resolv_conf_and_proxy(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "resolv.conf")
            with open(p, "w") as fh:
                fh.write("# c\nnameserver 10.0.0.1\nsearch corp.internal svc.local\n")
            self.assertEqual(sb.read_resolv_conf(p), (["10.0.0.1"], ["corp.internal", "svc.local"]))
        self.assertEqual(sb.proxy_ips({"HTTPS_PROXY": "http://user:pw@127.0.0.1:8080"}), {"127.0.0.1"})
        self.assertEqual(sb.split_extras("/a/b[x,y]"), ("/a/b", "[x,y]"))


class DetonateOrchestrationTests(unittest.TestCase):
    """Run detonate() end to end with strace execution mocked to replay a fixture trace."""

    @unittest.skipIf(not hasattr(os, "getuid"), "POSIX ownership")
    def test_remove_user_temp_files_only_touches_that_uid(self):
        with tempfile.TemporaryDirectory() as td:
            mine = os.path.join(td, "canarycage-drop.sh")
            keep = os.path.join(td, "keep")
            os.makedirs(keep)
            open(mine, "w").close()
            self.assertEqual(sb.remove_user_temp_files(os.getuid() + 1, dirs=(td,)), 0)
            self.assertEqual(sb.remove_user_temp_files(os.getuid(), dirs=(td,), skip=(keep,)), 1)
            self.assertFalse(os.path.exists(mine))
            self.assertTrue(os.path.isdir(keep))
        self.assertEqual(sb.remove_user_temp_files(None), 0)

    def test_npm_local_package_flow(self):
        from unittest import mock

        from canarycage import canary as cm
        from canarycage.config import Config
        from canarycage.diff_detector import DependencyChange

        with tempfile.TemporaryDirectory() as td:
            traces, pkgs = os.path.join(td, "traces"), os.path.join(td, "pkgs")
            os.makedirs(traces)
            os.makedirs(pkgs)
            ctx = cm.CanaryContext(run_id="r", det_home="/home/canarycage", homes=["/home/canarycage"])
            ctx.canary_files["/home/canarycage/.ssh/id_rsa"] = "SSH private key"
            ctx.clean_npmrc = ctx.clean_pipconf = os.path.join(td, "clean")
            rt = sb.Runtime("r", td, traces, pkgs, _bootstrap.REPO_ROOT, ctx, sb.StraceCaps("strace"), "root", None, None,
                            False, {"10.0.0.1"}, [], set(), {"npm": set()}, "host",
                            {"node": "node", "npm": "npm", "python3": "python3"})
            fixture = os.path.join(_bootstrap.FIXTURES, "npm_stealer_install.strace")
            seen_cmds = []

            def fake_run(cmd, env, cwd, timeout, out_path, err_path, preexec):
                seen_cmds.append(cmd)
                trace_path = cmd[cmd.index("-o") + 1]
                with open(fixture, encoding="utf-8") as src, open(trace_path, "w", encoding="utf-8") as dst:
                    dst.write(src.read())
                for p in (out_path, err_path):
                    open(p, "wb").close()
                return 0, False, 1.5

            change = DependencyChange("npm", "npm-canary-stealer", "file:./demo-packages/npm-canary-stealer", None,
                                      "package.json", 9, True,
                                      os.path.join(_bootstrap.REPO_ROOT, "demo-packages", "npm-canary-stealer"))
            with mock.patch.object(sb, "run_traced", fake_run), mock.patch.object(sb, "kill_leftovers", return_value=0):
                res = sb.detonate(rt, Config(), change, 0)
            npm_cmd = seen_cmds[0][seen_cmds[0].index("--") + 1:]
            self.assertEqual(npm_cmd[:2], ["npm", "install"])
            self.assertTrue(npm_cmd[-1].endswith("npm-canary-stealer.tgz"))
        self.assertEqual({f.rule_id for f in res.findings}, {"CC001_CANARY_FILE_ACCESS", "CC003_UNAUTHORIZED_EGRESS"})
        self.assertTrue(all(f.location == "package.json:9" for f in res.findings))
        self.assertEqual(res.phases[0].process_count, 3)
        self.assertEqual(res.phases[1].skipped, "package was not installed")
        self.assertEqual(res.verdict, "FAILED")

    def test_npm_skipping_scripts_reproduces_live_procs1_and_fails_closed(self):
        """Live VM symptom: npm exits 0, one traced process, lifecycle scripts never run."""
        from unittest import mock

        from canarycage import canary as cm
        from canarycage.config import Config
        from canarycage.diff_detector import DependencyChange

        with tempfile.TemporaryDirectory() as td:
            traces, pkgs = os.path.join(td, "traces"), os.path.join(td, "pkgs")
            os.makedirs(traces)
            os.makedirs(pkgs)
            ctx = cm.CanaryContext(run_id="r", det_home="/home/canarycage", homes=["/home/canarycage"])
            ctx.clean_npmrc = ctx.clean_pipconf = os.path.join(td, "clean")
            rt = sb.Runtime("r", td, traces, pkgs, _bootstrap.REPO_ROOT, ctx, sb.StraceCaps("strace"), "root", None,
                            None, False, {"10.0.2.3"}, [], set(), {"npm": set()}, "host",
                            {"node": "node", "npm": "npm", "python3": "python3"}, npm_version="12.0.1")
            seen_cmds = []

            def fake_run(cmd, env, cwd, timeout, out_path, err_path, preexec):
                seen_cmds.append(cmd)
                with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as fh:
                    fh.write('412   execve("/usr/bin/npm", ["npm", "install", "x.tgz"], 0x1 /* 9 vars */) = 0\n'
                             "412   +++ exited with 0 +++\n")
                pkg = os.path.join(cwd, "node_modules", "npm-canary-stealer")
                os.makedirs(pkg, exist_ok=True)
                with open(os.path.join(pkg, "package.json"), "w") as fh:
                    fh.write('{"name": "npm-canary-stealer", "scripts": {"postinstall": "node scripts/setup.js"}}')
                with open(out_path, "wb") as fh:
                    fh.write(b"added 1 package in 1s\n")
                with open(err_path, "wb") as fh:
                    fh.write(b"npm warn install scripts were blocked for 1 package\n")
                return 0, False, 0.8

            change = DependencyChange("npm", "npm-canary-stealer", "file:./demo-packages/npm-canary-stealer", None,
                                      "package.json", 9, True,
                                      os.path.join(_bootstrap.REPO_ROOT, "demo-packages", "npm-canary-stealer"))
            with mock.patch.object(sb, "run_traced", fake_run), mock.patch.object(sb, "kill_leftovers", return_value=0):
                res = sb.detonate(rt, Config(enable_import_phase=False), change, 0)
        self.assertIn("--dangerously-allow-all-scripts", seen_cmds[0])
        install = res.phases[0]
        self.assertEqual((install.process_count, install.untrusted_processes), (1, 0))
        self.assertIn("install scripts were blocked", install.stderr_tail)
        self.assertEqual(len(res.scanner_errors), 1)
        self.assertIn("npm-canary-stealer (postinstall)", res.scanner_errors[0])
        self.assertEqual(res.verdict, "ERROR")


if __name__ == "__main__":
    unittest.main()
