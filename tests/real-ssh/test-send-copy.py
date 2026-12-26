"""A server copies files from the laptop (`syq cp --from @laptop`), approved there.

Fixtures live in disposable directories under the receiving root; the copy
writes only into a fresh server directory.
"""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import time

from syq_real_ssh_lab import run


receive_root = Path("/tmp/syq-real-ssh-receive")
fixture = receive_root / "send-fixture"
(fixture / ".kube" / "cache").mkdir(parents=True)
(fixture / ".kube" / "config").write_bytes(b"clusters: []\n")
large = os.urandom(6 * 1024 * 1024)
(fixture / ".kube" / "cache" / "large").write_bytes(large)
(fixture / ".kube" / "link").symlink_to("config")
(fixture / "kube-link").symlink_to(".kube")
outside = Path(tempfile.mkdtemp(prefix="syq-send-outside-"))
(outside / "secret").write_bytes(b"secret")
(fixture / "escape").symlink_to(outside)
(fixture / "sub").mkdir()
(fixture / "sub" / "sibling").symlink_to("../.kube")
before = sorted(str(path.relative_to(fixture)) for path in fixture.rglob("*"))
server = run("ssh", "source", "mktemp -d /tmp/syq-send-destination.XXXXXX").strip()


def server_command(arguments, tcp, udp=False):
    # No agent and no key on the server: only the laptop's approval lets this work.
    return ('test -z "${SSH_AUTH_SOCK:-}" && test ! -e ~/.ssh/id_ed25519 && exec env '
            + ("SYQ_TEST_UDP=1 SYQ_TEST_UDP_FIREWALL=5000 " if udp else
               "SYQ_TEST_REQUIRE_TCP=1 " if tcp else "") + shlex.join(arguments))


def copy(sources, into, *, allow=True, success=True, tcp=True, extra=(), binary="syq",
         prompt=True, udp=False):
    arguments = [binary, "cp", "--from", "@laptop", *sources, "--into", server + "/" + into,
                 "--performance-tuning", "workers=2", *extra]
    if not tcp:
        arguments.append("--no-tcp")
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(["ssh", "source", server_command(arguments, tcp, udp)],
                                   stdout=output, stderr=output, start_new_session=True)
        try:
            request = None
            if prompt:
                pending = json.loads(run("syq", "persist", "receive", "pending", "--json",
                                         "--wait", "--timeout", "15"))
                assert len(pending) == 1, pending
                request = pending[0]
                assert request["kind"] == "send", request
                assert "leave this machine" in request["permission"], request
                assert "destination" not in request, request
                run("syq", "persist", "receive", "approve" if allow else "deny", request["id"])
            deadline = time.monotonic() + 60
            while True:
                try:
                    code = process.wait(timeout=5)
                    break
                except subprocess.TimeoutExpired:
                    print("Waiting for copy from the laptop:", into, flush=True)
                    assert time.monotonic() < deadline, "copy exceeded fixture deadline"
            output.seek(0)
            text = output.read().decode(errors="replace")
            assert (code == 0) == success, (code, text)
            assert json.loads(run("syq", "persist", "receive", "pending", "--json")) == []
            return request, text
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)


def server_digest(path):
    return run("ssh", "source", "sha256sum " + shlex.quote(server + "/" + path)).split()[0]


print("case: sending asks, even where receiving is approved automatically", flush=True)
run("syq", "persist", "receive", "on", "--auto-approve-root", str(receive_root), "--notify", "off")
run("syq", "persist", "receive", "wait", "source", "--timeout", "30")
request, _ = copy(["send-fixture/.kube"], "denied", allow=False, success=False)
assert request["paths"][0].startswith('"' + str(fixture / ".kube") + '" '), request
run("ssh", "source", "test ! -e " + shlex.quote(server + "/denied/.kube"))

for tcp in [True, False]:
    label = "tcp" if tcp else "ssh"
    print("case: an approved copy from the laptop over", label, flush=True)
    copy(["send-fixture/.kube"], label, tcp=tcp)
    assert server_digest(label + "/.kube/cache/large") == hashlib.sha256(large).hexdigest()
    assert run("ssh", "source", "cat " + shlex.quote(server + "/" + label + "/.kube/config")) \
        == "clusters: []\n"
    assert run("ssh", "source", "readlink " + shlex.quote(server + "/" + label + "/.kube/link")) \
        .strip() == "config"

print("case: both directions use the registration's SSH peer for UDP", flush=True)
_, text = copy(["send-fixture/.kube"], "udp", udp=True, extra=["-vv", "--stats"])
assert "past a firewall that lets in only answers" in text and "udp packets sent again:" in text, text
assert server_digest("udp/.kube/cache/large") == hashlib.sha256(large).hexdigest()
arguments = ["syq", "cp", "-vv", "--stats", server + "/udp/.kube/cache/large", "--to", "@laptop",
             "--as", "returned-udp"]
result = subprocess.run(["ssh", "source", "unset SSH_CONNECTION; " + server_command(arguments, False, True)],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
assert result.returncode == 0 and "past a firewall that lets in only answers" in result.stdout, result.stdout
assert "udp packets sent again:" in result.stdout, result.stdout
assert (receive_root / "returned-udp").read_bytes() == large

print("case: the laptop paces a capped copy on the bytes it sends", flush=True)
paced = receive_root / "send-paced"
paced.mkdir()
# 8 MiB that compresses to a few kilobytes, and 1 MiB that does not.
(paced / "compressible").write_bytes(b"syq pacing test\n" * (1 << 19))
incompressible = os.urandom(1 << 20)
(paced / "random").write_bytes(incompressible)
for tcp in [True, False]:
    label = "paced-" + ("tcp" if tcp else "ssh")
    results = server + "/" + label + ".ndjson"
    copy(["send-paced"], label, tcp=tcp,
         extra=["--resource-limits", "bandwidth=2M", "--results=" + results])
    terminal = json.loads(run("ssh", "source", "tail -n 1 " + shlex.quote(results)))
    # The megabyte that does not compress takes half a second at 2 MiB/s.
    # Pacing file data rather than the bytes sent would take four seconds
    # more for the rest.
    transfer_ms = terminal["timings"]["transfer_ms"]
    assert 400 <= transfer_ms < 3000, (label, terminal)
    assert server_digest(label + "/send-paced/random") == hashlib.sha256(incompressible).hexdigest()
    print(json.dumps({"route": "from the laptop", "transport": label,
                      "transfer_ms": transfer_ms}), flush=True)
shutil.rmtree(paced)

print("case: another server build hands the copy to the laptop's helper", flush=True)
copy(["send-fixture/.kube/config"], "other-build", binary="syq-other-build")
assert run("ssh", "source", "cat " + shlex.quote(server + "/other-build/config")) == "clusters: []\n"

print("case: a named symlink needs --follow-src or --src-non-dir", flush=True)
_, text = copy(["send-fixture/kube-link"], "link-refused", success=False)
assert "--follow-src" in text, text
copy(["--src-non-dir", "send-fixture/kube-link"], "link-kept")
assert run("ssh", "source", "readlink " + shlex.quote(server + "/link-kept/kube-link")) \
    .strip() == ".kube"

print("case: a mapping renames files read from the laptop", flush=True)
mapping = server + "-mapping.ndjson"
run("ssh", "source", "printf '%s\\n' " + shlex.quote(json.dumps(
    {"src": {"encoding": "utf-8", "value": ".kube/config"}, "dst": {"encoding": "utf-8", "value": "renamed/config"}}))
    + " > " + shlex.quote(mapping))
request, _ = copy(["--mapping", mapping, "-C", "send-fixture"], "mapped")
assert request["paths"][0].startswith('"' + str(fixture) + '" '), request
assert run("ssh", "source", "cat " + shlex.quote(server + "/mapped/renamed/config")) \
    == "clusters: []\n"
run("ssh", "source", "test ! -e " + shlex.quote(server + "/mapped/renamed/cache"))

print("case: reads outside the receiving root are refused without asking", flush=True)
for path in [str(outside / "secret"), "../" + outside.name + "/secret"]:
    _, text = copy([path], "outside", success=False, prompt=False)
    assert "inside its receiving root" in text, text
run("ssh", "source", "test ! -e " + shlex.quote(server + "/outside/secret"))

print("case: symlinks can't lead reads out of the receiving root", flush=True)
for base in [["--root", "send-fixture/escape"], ["-C", "send-fixture/escape"], []]:
    for follow in [[], ["--follow-src"]]:
        named = ["secret"] if base else ["send-fixture/escape/secret"]
        _, text = copy([*base, *follow, "--src-non-dir", *named], "escaped", success=False)
        assert any(reason in text for reason in [
            "refusing to follow symlink", "outside its root",
            "outside its --root directory"]), (base, follow, text)
        run("ssh", "source", "test ! -e " + shlex.quote(server + "/escaped/secret"))

print("case: the command's own --root still confines inside the receiving root", flush=True)
_, text = copy(["--root", "send-fixture/sub", "--follow-src", "--src-non-dir", "sibling/config"],
               "sibling", success=False)
assert "outside its --root directory" in text, text
copy(["-C", "send-fixture/sub", "--follow-src", "--src-non-dir", "sibling/config"], "sibling")
assert run("ssh", "source", "cat " + shlex.quote(server + "/sibling/config")) == "clusters: []\n"

print("case: ~/ paths read the laptop's home and show where", flush=True)
token = Path.home() / "syq-send-token"
token.write_bytes(b"real\n")
cwd = Path(tempfile.mkdtemp(prefix="syq-send-cwd-"))
(cwd / "~").mkdir()
(cwd / "~" / "syq-send-token").write_bytes(b"decoy\n")
run("syq", "persist", "receive", "on", "--no-root", "--cwd", str(cwd), "--notify", "off")
run("syq", "persist", "receive", "wait", "source", "--timeout", "30")
request, _ = copy(["~/syq-send-token"], "home")
assert request["paths"][0].startswith('"' + str(token) + '" '), request
assert run("ssh", "source", "cat " + shlex.quote(server + "/home/syq-send-token")) == "real\n"
run("syq", "persist", "receive", "on", "--root", str(receive_root), "--auto-cwd", "--notify", "off")
run("syq", "persist", "receive", "wait", "source", "--timeout", "30")
_, text = copy(["~/syq-send-token"], "home-rooted", success=False, prompt=False)
assert "inside its receiving root" in text and str(receive_root) not in text, text
token.unlink()

# Nothing changed on the laptop.
assert sorted(str(path.relative_to(fixture)) for path in fixture.rglob("*")) == before
run("ssh", "source", "rm -rf " + shlex.quote(server) + " " + shlex.quote(mapping))
