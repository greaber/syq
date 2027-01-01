#!/usr/bin/env python3
"""The Linux test runners isolate both discovery and execution."""
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from support import SCRIPTS
import local_storage
from test_network import container, isolated
from tooling import ToolError

spec = importlib.util.spec_from_file_location("rust_tests", SCRIPTS / "test.py")
rust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rust)


@unittest.skipUnless(sys.platform == "linux", "Linux network namespaces")
class TestNetwork(unittest.TestCase):
    def test_only_loopback_even_in_a_child(self):
        # No packet needs to leave the machine to test the boundary.
        probe = """
import json, os, socket, subprocess, sys
assert os.stat('/proc/self/ns/net').st_ino != int(sys.argv[1])
# The inherited sysfs mount can still describe the host's network.
links = json.loads(subprocess.check_output(["ip", "-j", "link", "show", "up"]))
assert [link["ifname"] for link in links] == ["lo"]
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    with socket.create_connection(listener.getsockname(), timeout=2):
        listener.accept()[0].close()
"""
        parent = str(os.stat("/proc/self/ns/net").st_ino)
        subprocess.run(isolated([sys.executable, "-c", probe, parent]), check=True, timeout=15)

    def test_arguments_and_environment_reach_the_command_unchanged(self):
        probe = "import json, os, sys; print(json.dumps([sys.argv[1:], dict(os.environ)]))"
        arguments = ["", "two words", "$1", "--rtt", "'"]
        env = dict(os.environ, delay="mine", memory="mine", capabilities="mine")
        # A plain shell adds a few variables of its own, such as PWD.
        plain = ["sh", "-c", 'exec "$@"', "sh", sys.executable, "-c", probe, *arguments]
        expected = json.loads(subprocess.check_output(plain, env=env))
        result = json.loads(subprocess.check_output(isolated([sys.executable, "-c", probe, *arguments]), env=env))
        self.assertEqual(result, expected)

    def test_setup_failure_does_not_run_the_command(self):
        with tempfile.TemporaryDirectory() as work:
            sentinel = Path(work, "ran")
            broken = Path(work, "ip")
            broken.write_text("#!/bin/sh\nexit 31\n")
            broken.chmod(0o755)
            result = subprocess.run(isolated(["touch", str(sentinel)]),
                                    env=dict(os.environ, PATH=work + ":" + os.environ["PATH"]))
            self.assertEqual(result.returncode, 31)
            self.assertFalse(sentinel.exists())

    def test_round_trip_and_network_settings(self):
        probe = """
import json, os, subprocess
from pathlib import Path
rules = json.loads(subprocess.check_output(["tc", "-j", "qdisc", "show", "dev", "lo"]))
assert rules[0]["kind"] == "netem", rules
# Half the round trip each way, in seconds.
assert abs(rules[0]["options"]["delay"]["delay"] - 0.0125) < 1e-6, rules
assert rules[0]["options"]["limit"] == 1_000_000, rules
assert Path("/proc/sys/net/ipv4/tcp_tw_reuse").read_text().strip() == "0"
ports = Path("/proc/sys/net/ipv4/ip_local_port_range")
try:
    ports.write_text("30000 30099")
    changed = True
except PermissionError:
    changed = False
assert changed == (os.environ["ADMIN"] == "yes")
"""
        if subprocess.run(["unshare", "-rn", "tc", "qdisc", "add", "dev", "lo", "root", "netem"],
                          stderr=subprocess.DEVNULL).returncode:
            self.skipTest("this kernel has no netem")
        for admin in (False, True):
            with self.subTest(admin=admin):
                subprocess.run(isolated([sys.executable, "-c", probe], rtt=25, net_admin=admin),
                               env=dict(os.environ, ADMIN="yes" if admin else "no"), check=True, timeout=15)

    def test_script_cannot_silently_change_the_measured_login(self):
        with tempfile.TemporaryDirectory() as work:
            wrapper = Path(work) / "ssh"
            wrapper.write_text("#!/bin/sh\n# OpenSSH_10.0\nexit 0\n")
            wrapper.chmod(0o700)
            if os.getuid() == 0:
                self.skipTest("SSH fixture runs without root")
            result = subprocess.run([sys.executable, SCRIPTS / "test_network.py", "--ssh", "true"],
                                    env=dict(os.environ, PATH=work + ":" + os.environ["PATH"]),
                                    text=True, capture_output=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("OpenSSH itself", result.stderr)

    def test_require_an_explicit_link(self):
        for options in (["--up-mbit", "1"], ["--ssh", "--s3"], ["--block", "udp"],
                        ["--ssh", "--queue-packets", "500"], ["--ssh", "--up-mbit", "nan"],
                        ["--ssh", "--down-mbit", "-1"]):
            with self.subTest(options=options):
                result = subprocess.run([sys.executable, SCRIPTS / "test_network.py", *options, "true"],
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_link_buffers_are_separate_from_packets_in_flight(self):
        import ssh_network

        with patch.object(ssh_network, "run") as run:
            ssh_network.link(106, 1000, 250, 128, "direct")
        rules = {}
        for call in run.call_args_list:
            args = call.args
            if "qdisc" in args:
                self.assertEqual(args[0], "nsenter")
                router = args[1].split("/")[-1]
                device = args[args.index("dev") + 1]
                rules[router, device] = args[args.index("netem") + 1:]
        self.assertEqual(rules, {
            ("a", "east"): ("rate", "1000000000bit", "24", "limit", "128"),
            ("b", "west"): ("rate", "250000000bit", "24", "limit", "128"),
            ("b", "east"): ("delay", "53.000000ms", "limit", "1000000"),
            ("a", "west"): ("delay", "53.000000ms", "limit", "1000000"),
        })
        firewall = run.call_args.kwargs["input"]
        self.assertIn("udp counter drop", firewall)
        self.assertIn("tcp dport != 2222 counter drop", firewall)

    def test_only_delay_queue_drops_invalidate_a_trial(self):
        import contextlib
        import io
        import ssh_network

        def qdisc(drops):
            return json.dumps([dict(kind="netem", dev="east", bytes=200, packets=2, drops=drops)])

        def read_drops(rate, delay):
            replies = [qdisc(rate), qdisc(delay), "", "", "[]", "[]", "[]", "[]"]
            with patch.object(subprocess, "check_output", side_effect=replies), contextlib.redirect_stderr(io.StringIO()):
                ssh_network.statistics()

        read_drops(2, 0)
        with self.assertRaisesRegex(SystemExit, "delay queue"):
            read_drops(0, 1)

    def require_ssh_link(self):
        import shutil

        for tool in ("sshd", "ssh", "ssh-keygen", "ethtool", "ss", "nft", "tc", "nsenter"):
            if not shutil.which(tool):
                self.skipTest(f"SSH fixture needs {tool}")
        if os.getuid() == 0:
            self.skipTest("SSH fixture runs without root")
        if subprocess.run(["unshare", "-rn", "tc", "qdisc", "add", "dev", "lo", "root", "netem"],
                          stderr=subprocess.DEVNULL).returncode:
            self.skipTest("this kernel has no netem")

    def test_ssh_link_reaches_a_private_peer_and_returns_the_command_status(self):
        self.require_ssh_link()
        probe = """
from pathlib import Path
import os, pwd, subprocess
assert os.environ["HOME"] == pwd.getpwuid(os.getuid()).pw_dir == "/run/home"
assert os.environ["TMPDIR"] == os.environ["XDG_RUNTIME_DIR"] == "/run/home/client"
assert Path("/run/data").is_mount()
Path("/run/data/client").write_text("shared")
assert os.umask(0o077) == 0
assert Path("/run/home/.ssh/config").stat().st_mode & 0o077 == 0
assert not subprocess.check_output(["ip", "route", "show", "default"])
assert "east" in subprocess.check_output(["ip", "route", "get", "10.99.2.2"], text=True)
remote = subprocess.check_output(["ssh", "far", "readlink /proc/self/ns/net; grep CapEff /proc/self/status; "
                                  "printenv TMPDIR; cat /run/data/client"],
                                 text=True).splitlines()
assert remote[0] != os.readlink("/proc/self/ns/net")
assert int(remote[1].split()[1], 16) == 0
assert remote[2:] == ["/run/home/server", "shared"]
assert int(Path("/proc/self/status").read_text().split("CapEff:")[1].split()[0], 16) == 0
raise SystemExit(7)
"""
        result = subprocess.run([sys.executable, SCRIPTS / "test_network.py", "--ssh", "--rtt", ".5",
                                 "--up-mbit", "100", "--block", "udp", sys.executable, "-c", probe],
                                text=True, capture_output=True, timeout=20, umask=0)
        self.assertEqual(result.returncode, 7, result.stderr)
        stats = json.loads(result.stderr.split("SSH network ")[-1])
        for queue in ("up_rate", "up_delay", "down_delay"):
            self.assertGreater(stats[queue]["bytes"], 0)
        self.assertNotIn("down_rate", stats)
        self.assertEqual(len(stats["link_drops"]), 6)
        self.assertIn("rx", stats["link_drops"]["far.west"])

    def test_stopping_ssh_launcher_also_ends_a_separate_session(self):
        import select

        self.require_ssh_link()
        # A detached worker holds stdout open. EOF verifies the namespace
        # went away even though only the launcher's PID got a signal.
        worker = "import os, time; os.setsid(); print('ready', flush=True); time.sleep(60)"
        with subprocess.Popen([sys.executable, SCRIPTS / "test_network.py", "--ssh",
                               sys.executable, "-c", worker], stdout=subprocess.PIPE) as launcher:
            try:
                self.assertTrue(select.select([launcher.stdout], [], [], 15)[0])
                self.assertEqual(launcher.stdout.readline(), b"ready\n")
                launcher.terminate()
                launcher.communicate(timeout=5)
                self.assertNotEqual(launcher.returncode, 0)
            finally:
                launcher.kill()

    def test_replay_lists_only_the_revisions_it_needs(self):
        cmd = [sys.executable, SCRIPTS / "check-network-replay.py", "--revisions"]
        single = subprocess.check_output([*cmd, "tcp-auto"], text=True).splitlines()
        pair = subprocess.check_output([*cmd, "tcp-auto", "tcp-four"], text=True).splitlines()
        self.assertEqual(len(single), 1)
        self.assertEqual(single, pair)
        self.assertEqual(subprocess.run([*cmd, "typo"], capture_output=True).returncode, 2)

    def test_replay_checks_differences_even_when_each_time_is_close(self):
        import contextlib
        import io
        import runpy

        replay = runpy.run_path(str(SCRIPTS / "check-network-replay.py"))

        def measure(ms, route="udp", udp=323):
            return [dict(ms=ms, udp=udp, transport=route, login=True)]

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(replay["compare"]({"udp-auto": measure(3596), "udp-four": measure(3108, udp=267)}))
            self.assertEqual(replay["compare"]({"udp-auto": measure(3160), "udp-four": measure(3108, udp=267)}),
                             ["udp"])
            self.assertIn("udp-auto", replay["compare"]({"udp-auto": measure(3596, "tcp")}))
            self.assertIn("udp-auto", replay["compare"]({"udp-auto": measure(3596, udp=263)}))

    def storage(self, *command, server=None, **kwargs):
        """Start test_network.py --s3 with a stand-in for the server that Docker provides."""
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        env = dict(os.environ, SYQ_TOOLS_DIR=work.name, AWS_PROFILE="mine", SYQ_S3_DIAGNOSTICS="1",
                   SYQ_S3_ENDPOINT="http://mine.invalid", http_proxy="http://mine.invalid")
        with patch.dict(os.environ, env):
            program = local_storage.cached_server()
        program.write_text(server or f"""#!{sys.executable}
import http.server, os, sys
assert sys.argv[1] == "server" and os.path.ismount(sys.argv[-1])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/crash":
            os._exit(3)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()
    do_PUT = do_GET
    def log_message(self, *_):
        print(self.command, self.path, file=sys.stderr, flush=True)
http.server.HTTPServer(("127.0.0.1", 9000), Handler).serve_forever()
""")
        program.chmod(0o755)
        process = subprocess.Popen([sys.executable, str(SCRIPTS / "test_network.py"), "--s3", *command],
                                   env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process

    def test_storage_server_beside_a_command(self):
        process = self.storage("--", sys.executable, "-c", """
import os, sys, urllib.request
urllib.request.urlopen(os.environ["AWS_ENDPOINT_URL_S3"] + "/" + os.environ["SYQ_TEST_BUCKET"]).close()
assert not {"AWS_PROFILE", "SYQ_S3_ENDPOINT", "http_proxy"} & set(os.environ)
assert os.environ["SYQ_S3_DIAGNOSTICS"] == "1"
print("copied")
sys.exit(7)
""")
        # The server holds stderr open, so this also waits for it to end.
        out, err = process.communicate(timeout=30)
        self.assertEqual((process.returncode, out), (7, "copied\n"), err)
        self.assertIn("PUT /syq-test", err)

    def test_storage_server_that_fails(self):
        process = self.storage("true", server="#!/bin/sh\nexit 3\n")
        _, err = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 1)
        self.assertIn("storage server ended with status 3", err)
        # The command's own success does not hide that the server crashed.
        process = self.storage(sys.executable, "-c", """
import os, urllib.request
try:
    urllib.request.urlopen(os.environ["AWS_ENDPOINT_URL_S3"] + "/crash")
except OSError:
    pass
""")
        _, err = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 1, err)
        self.assertIn("storage server ended with status 3", err)

    def test_interruption_also_ends_workers_in_their_own_session(self):
        process = self.storage(sys.executable, "-c", """
import subprocess, time
worker = subprocess.Popen(["sleep", "300"], start_new_session=True)
print(worker.pid, flush=True)
time.sleep(300)
""")
        worker = int(process.stdout.readline())
        os.kill(worker, 0)
        process.terminate()
        _, err = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 128 + signal.SIGTERM, err)
        with self.assertRaises(ProcessLookupError):
            os.kill(worker, 0)

    def test_container_has_no_host_network_or_control_socket(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work) / "fixtures"
            directory.mkdir()
            command = container(directory, mounts=[(directory, "/tmp/build/target")])
            self.assertTrue((Path(work) / "scratch/build/target").is_dir())
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertNotIn("--privileged", command)
        self.assertFalse(any("docker.sock" in arg for arg in command))
        self.assertNotIn("-p", command)
        for option in ("HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy="):
            self.assertIn(option, command)

    def run_rust(self, matches, *args, fail=0):
        bins = json.dumps({"rust-build-meta": {"target-directory": str(rust.ROOT / "target"),
                                               "build-directory": "/separate/build"}})
        cases = {name: {"filter-match": {"status": status}} for name, status in matches.items()}
        listing = json.dumps({"rust-suites": {"syq::local": {"testcases": cases}}})
        calls = []

        def run(*cmd, **kwargs):
            calls.append(cmd)
            if cmd[0] == "cargo":
                self.assertIn("--locked", cmd)
                if "nextest" in cmd:
                    self.assertIn("binaries-only", cmd)
                    return 0, bins
                self.assertIn("metadata", cmd)
                self.assertNotIn("--no-deps", cmd)
                return 0, "{}"
            self.assertIn(cmd[0], ("docker", "unshare"))
            if cmd[0] == "docker":
                self.assertIn("type=bind,src=/separate/build,dst=/separate/build,readonly", cmd)
                self.assertEqual(cmd[cmd.index("--network") + 1], "none")
                for name in ("SYQ_DST_SEED", "SYQ_DST_ITERS", "SYQ_DIFF_SEED", "SYQ_DIFF_SEEDS"):
                    self.assertEqual(cmd[cmd.index(name) - 1], "-e")
            if "list" in cmd:
                return 0, listing
            return fail if cmd[0] == "docker" else 0, None

        with patch.object(sys, "argv", ["test.py", *args]), patch.object(rust.shutil, "which", return_value="/nextest"), \
                patch.object(rust, "ForwardSignals") as children:
            children.return_value.run.side_effect = run
            return rust.main(), calls

    def test_macos_hands_over_with_a_cache_of_its_own(self):
        class HandedOver(Exception):
            pass

        with tempfile.TemporaryDirectory() as work:
            old = Path(work) / "target" / "test-user" / "cache" / "old"
            old.mkdir(parents=True)
            with patch.object(rust, "ROOT", Path(work)), patch.object(os, "chdir"), \
                    patch.object(sys, "platform", "darwin"), \
                    patch.object(sys, "argv", ["test.py", "--test", "local", "--", "--exact", "name"]), \
                    patch.object(os, "execvp", side_effect=HandedOver) as handed_over:
                with self.assertRaises(HandedOver):
                    rust.main()
            self.assertFalse(old.exists())
            program, args = handed_over.call_args.args
            self.assertEqual(program, "env")
            self.assertIn(f"XDG_CACHE_HOME={old.parent}", args)
            self.assertEqual(args[args.index("cargo"):], [
                "cargo", "nextest", "run", "--locked", "--test", "local", "--", "--exact", "name"])

    def test_target_symlink_outside_checkout(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "checkout"
            root.mkdir()
            build = Path(work).resolve() / "shared"
            build.mkdir()
            (root / "target").symlink_to(build, target_is_directory=True)
            with patch.object(rust, "ROOT", root), patch.object(os, "chdir"):
                _, calls = self.run_rust({"test": "matches"})
            self.assertIn(f"type=bind,src={build},dst={build},readonly", calls[2])

    def test_mixed_selection_and_failure(self):
        result, calls = self.run_rust({"remote::example": "matches", "mv::another": "matches"},
                                      "--test", "local", "-E", "test(example) | test(another)",
                                      "--profile", "full", "-j", "3", fail=100)
        self.assertEqual(result, 100)
        self.assertEqual([cmd[0] for cmd in calls], ["cargo", "cargo", "docker", "docker", "unshare"])
        self.assertIn("--test", calls[0])
        for cmd in calls[3:]:
            self.assertIn("full", cmd)
            self.assertIn("--test-threads", cmd)
            self.assertIn("(test(example) | test(another))", cmd[cmd.index("-E") + 1])

    def test_dependency_filter_and_clone_capable_filesystem(self):
        expression = "deps(=syq) & package(=syq-expr)"
        result, calls = self.run_rust({"name": "matches"}, "-E", expression)
        self.assertEqual(result, 0)
        for command in calls[2:]:
            self.assertIn(expression, command[command.index("-E") + 1])
        _, calls = self.run_rust({"sparse::a_sparse_source_is_cloned_in_place_too": "matches"})
        self.assertEqual(calls[-1][0], "unshare")

    def test_exact_name_and_unmatched_filters(self):
        result, calls = self.run_rust({"mv::example": "matches", "remote::another": "mismatch"},
                                      "--", "--exact", "mv::example")
        self.assertEqual(result, 0)
        self.assertEqual([cmd[0] for cmd in calls[2:]], ["docker", "unshare"])
        self.assertEqual(calls[-1][-3:], ("--", "--exact", "mv::example"))
        with self.assertRaisesRegex(ToolError, "no tests matched"):
            self.run_rust({"mv::example": "mismatch"}, "missing")


if __name__ == "__main__":
    unittest.main()
