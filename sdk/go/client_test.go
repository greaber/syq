package syq

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func stub(t *testing.T, body string) Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test syq")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return Client{SyqPath: path}
}

func TestArguments(t *testing.T) {
	zero := uint64(0)
	got := arguments("cp", CopyOptions{
		Src: []string{"-f", "$(touch x); *"}, Into: "x y", DryRun: true, MaxDelete: &zero,
	}, nil)
	want := []string{"cp", "--src=-f", "--src=$(touch x); *", "--max-delete=0", "--dry-run", "--into=x y", "--results-fd=3"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("arguments = %q", got)
	}
	got = arguments("find", FindOptions{Depth: &zero}, []string{"--help"})
	if !reflect.DeepEqual(got, []string{"find", "--depth=0", "--json", "--", "--help"}) {
		t.Fatalf("arguments = %q", got)
	}
}

func TestMappingBeforeDestination(t *testing.T) {
	got := arguments("cp", CopyOptions{Into: ".", Mapping: "pairs.ndjson",
		Ignore: []string{"a", "!ab"}, IgnoreFrom: []string{"first", "second"}}, nil)
	want := []string{"cp", "--mapping=pairs.ndjson", "--ignore=a", "--ignore=!ab",
		"--ignore-from=first", "--ignore-from=second", "--into=.", "--results-fd=3"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("arguments = %q", got)
	}
}

func TestSuccessfulDiagnostics(t *testing.T) {
	client := stub(t, "cat ../../tests/fixtures/automation/success.ndjson >&3\necho 'using SSH' >&2")
	result, err := client.Copy(context.Background(), CopyOptions{}, nil)
	if err != nil || result.Stderr != "using SSH\n" {
		t.Fatalf("result = %#v, error = %v", result, err)
	}
}

func TestPartialCopy(t *testing.T) {
	client := stub(t, "cat ../../tests/fixtures/automation/partial.ndjson >&3\n echo 'copy diagnostic' >&2\nexit 23")
	var events []Event
	_, err := client.Copy(context.Background(), CopyOptions{}, func(e Event) error {
		events = append(events, e)
		return nil
	})
	var failure *SyqError
	if !errors.As(err, &failure) || failure.ExitCode != 23 || failure.Stderr != "copy diagnostic\n" ||
		len(failure.Errors) != 1 || failure.Errors[0]["os_kind"] != "not_found" ||
		failure.Result["status"] != "partial" || len(events) != 4 {
		t.Fatalf("failure = %#v, events = %v", failure, events)
	}
}

func TestInvalidStream(t *testing.T) {
	for _, tt := range []struct{ script, want string }{
		{"exit 0", "missing terminal"},
		{`sed '1s/"dry_run":false/"dry_run":true/' ../../tests/fixtures/automation/success.ndjson >&3`, "run dry_run"},
		{`sed '$s/"dry_run":false/"dry_run":true/' ../../tests/fixtures/automation/success.ndjson >&3`, "result dry_run"},
		{"echo broken >&3", "line 1"},
		{"cat ../../tests/fixtures/automation/partial.ndjson >&3", "disagrees"},
		{"cat ../../tests/fixtures/automation/success.ndjson >&3\necho '{}' >&3", "follows terminal"},
	} {
		client := stub(t, tt.script)
		_, err := client.Copy(context.Background(), CopyOptions{}, nil)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", tt.script, err)
		}
	}
}

func TestStreamFraming(t *testing.T) {
	value := strings.Repeat("x", 100_000)
	data := fmt.Sprintf("{\"path\":%q,\"size\":18446744073709551615}\r\n{\"path\":\"z\"}", value)
	var events []Event
	err := readRecords(strings.NewReader(data), func(e Event) error {
		events = append(events, e)
		return nil
	})
	if err != nil || len(events) != 2 || events[0]["size"] != json.Number("18446744073709551615") ||
		events[0]["path"] != value || events[1]["path"] != "z" {
		t.Fatalf("read %d records: %v", len(events), err)
	}
	for _, data := range []string{"null\n", "{}{}", "\n", "{\"path\":\"\xff\"}\n"} {
		if readRecords(strings.NewReader(data), func(Event) error { return nil }) == nil {
			t.Errorf("accepted invalid record %q", data)
		}
	}
}

func TestCancellation(t *testing.T) {
	client := stub(t, "sleep 10 &\necho '{\"path\":\"ready\",\"pid\":'$$'}'\nwait")
	for _, cancelInHandler := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		refusal := errors.New("stop reading")
		expected := refusal
		var pid int
		started := time.Now()
		_, err := client.Ls(ctx, nil, LsOptions{}, func(e Event) error {
			pid, _ = strconv.Atoi(string(e["pid"].(json.Number)))
			if cancelInHandler {
				expected = context.Canceled
				cancel()
				return nil
			}
			return refusal
		})
		cancel()
		if time.Since(started) >= 3*time.Second || !errors.Is(err, expected) || pid == 0 || !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			t.Fatalf("pid %d, error %v (want %v and a reaped process)", pid, err, expected)
		}
	}
}

func TestCancelSkipsBufferedEvents(t *testing.T) {
	client := stub(t, `printf '{"path":"one"}\n{"path":"two"}\n'`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	_, err := client.Find(ctx, nil, FindOptions{}, func(Event) error {
		calls++
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("got %d callbacks, error %v", calls, err)
	}
}

func TestCancellationWithDetachedPipeHolder(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "terminated")
	t.Setenv("TERM_MARKER", marker)
	client := stub(t, `exec python3 - <<'PYTHON'
import json, os, signal, subprocess, time
def term(signum, frame):
    with open(os.environ["TERM_MARKER"], "w") as marker:
        marker.write("TERM")
signal.signal(signal.SIGTERM, term)
helper = subprocess.Popen(["sleep", "8"], start_new_session=True)
print(json.dumps(dict(path="ready", pid=os.getpid(), sid=os.getsid(0), helper=helper.pid)), flush=True)
time.sleep(8)
PYTHON`)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	started := time.Now()
	var pid, sid int
	_, err := client.Ls(ctx, nil, LsOptions{}, func(e Event) error {
		helper, _ := strconv.Atoi(e["helper"].(json.Number).String())
		t.Cleanup(func() { syscall.Kill(helper, syscall.SIGKILL) })
		pid, _ = strconv.Atoi(e["pid"].(json.Number).String())
		sid, _ = strconv.Atoi(e["sid"].(json.Number).String())
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || time.Since(started) >= 4*time.Second {
		t.Fatalf("cancellation took %v, error %v", time.Since(started), err)
	}
	if pid == 0 || pid != sid || !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		t.Fatalf("expected a reaped session leader, pid=%d sid=%d", pid, sid)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "TERM" {
		t.Fatalf("child did not handle SIGTERM: %q, %v", data, err)
	}
}

func TestInstalledSyq(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := Client{}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "-one"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "two")
	t.Run("environment dry-run", func(t *testing.T) {
		t.Setenv("SYQ_CP_OPTIONS", "--dry-run")
		_, err := client.Copy(ctx, CopyOptions{Cwd: dir, Src: []string{"-one"}, As: dest}, nil)
		if err == nil || !strings.Contains(err.Error(), "run dry_run") {
			t.Fatalf("expected dry_run mismatch, got %v", err)
		}
	})
	var terminal Event
	save := func(e Event) error { terminal = e; return nil }
	if _, err := client.Copy(ctx, CopyOptions{Cwd: dir, Src: []string{"-one"}, As: dest}, save); err != nil || terminal["status"] != "success" {
		t.Fatalf("copy: %v, %v", err, terminal)
	}
	if data, err := os.ReadFile(dest); err != nil || string(data) != "data" {
		t.Fatalf("copied data %q: %v", data, err)
	}
	var paths []string
	collect := func(e Event) error { paths = append(paths, e["path"].(string)); return nil }
	if _, err := client.Ls(ctx, []string{"-one"}, LsOptions{Cwd: dir}, collect); err != nil || !reflect.DeepEqual(paths, []string{"-one"}) {
		t.Fatalf("ls: %v, %q", err, paths)
	}
	paths = nil
	if _, err := client.Find(ctx, nil, FindOptions{Cwd: dir}, collect); err != nil || !reflect.DeepEqual(paths, []string{"-one", "two"}) {
		t.Fatalf("find: %v, %q", err, paths)
	}
	if _, err := client.Rm(ctx, RmOptions{Cwd: dir, Src: []string{"two"}}, save); err != nil || terminal["status"] != "success" {
		t.Fatalf("rm: %v, %v", err, terminal)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("removed file: %v", err)
	}
}
