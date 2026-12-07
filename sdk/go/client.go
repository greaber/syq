// Package syq runs the syq CLI on Linux and macOS.
package syq

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"syscall"
	"unicode/utf8"
)

// Event contains one native JSON object. Numbers retain their precision as json.Number.
type Event map[string]any

// Handler receives events in order. Returning an error stops the operation.
type Handler func(Event) error

type Client struct {
	SyqPath string // Local executable; defaults to SYQ_PATH, then syq on PATH.
}

type SyqError struct {
	ExitCode int // -1 when no exit status is available
	Stderr   string
	Errors   []Event
	Result   Event
	Cause    error
}

func (e *SyqError) Error() string { return fmt.Sprintf("syq: %v", e.Cause) }
func (e *SyqError) Unwrap() error { return e.Cause }

func (c Client) Copy(ctx context.Context, opts CopyOptions, handle Handler) error {
	if opts.Mapping == "-" {
		return errors.New("mapping needs a manifest file")
	}
	return c.run(ctx, "cp", opts, nil, handle)
}

func (c Client) Rm(ctx context.Context, opts RmOptions, handle Handler) error {
	return c.run(ctx, "rm", opts, nil, handle)
}

func (c Client) Ls(ctx context.Context, paths []string, opts LsOptions, handle Handler) error {
	return c.run(ctx, "ls", opts, paths, handle)
}

func (c Client) Find(ctx context.Context, paths []string, opts FindOptions, handle Handler) error {
	return c.run(ctx, "find", opts, paths, handle)
}

func arguments(command string, opts any, paths []string) []string {
	args := []string{command}
	fields := reflect.ValueOf(opts)
	for i := 0; i < fields.NumField(); i++ {
		flag := fields.Type().Field(i).Tag.Get("flag")
		switch value := fields.Field(i).Interface().(type) {
		case bool:
			if value {
				args = append(args, flag)
			}
		case string:
			if value != "" {
				args = append(args, flag+"="+value)
			}
		case *uint64:
			if value != nil {
				args = append(args, flag+"="+strconv.FormatUint(*value, 10))
			}
		case []string:
			for _, item := range value {
				args = append(args, flag+"="+item)
			}
		default:
			panic("unknown generated option type for " + flag)
		}
	}
	if command == "cp" || command == "rm" {
		return append(args, "--results-fd=3")
	}
	return append(append(args, "--json", "--"), paths...)
}

// Keep the end of stderr while os/exec drains it concurrently with the records.
type stderrTail []byte

func (t *stderrTail) Write(p []byte) (int, error) {
	const limit = 8192
	n := len(p)
	if n >= limit {
		*t = append((*t)[:0], p[n-limit:]...)
	} else {
		if excess := len(*t) + n - limit; excess > 0 {
			*t = (*t)[excess:]
		}
		*t = append(*t, p...)
	}
	return n, nil
}

func (c Client) run(ctx context.Context, command string, opts any, paths []string, handle Handler) error {
	path := c.SyqPath
	if path == "" {
		path = os.Getenv("SYQ_PATH")
	}
	if path == "" {
		path = "syq"
	}
	cmd := exec.CommandContext(ctx, path, arguments(command, opts, paths)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	var stderr stderrTail
	cmd.Stderr = &stderr
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	defer reader.Close()
	automation := command == "cp" || command == "rm"
	if automation {
		cmd.ExtraFiles = []*os.File{writer}
	} else {
		cmd.Stdout = writer
	}
	err = cmd.Start()
	writer.Close()
	if err != nil {
		return &SyqError{ExitCode: -1, Cause: err}
	}
	waited := false
	defer func() {
		if !waited {
			cmd.Cancel()
			cmd.Wait()
		}
	}()

	var terminal Event
	var errorEvents []Event
	seq := 0
	parseErr := readRecords(reader, func(event Event) error {
		if automation {
			if terminal != nil {
				return errors.New("record follows terminal result")
			}
			kind, err := recordType(event, command, seq)
			if err != nil {
				return err
			}
			seq++
			switch kind {
			case "result":
				terminal = event
				return nil
			case "error":
				errorEvents = append(errorEvents, event)
			case "":
				return nil // Additive record type in a supported schema.
			}
		} else if _, ok := event["path"].(string); !ok {
			return errors.New("listing entry has no path")
		}
		if handle != nil {
			return handle(event)
		}
		return nil
	})
	if parseErr != nil {
		cmd.Cancel()
	}
	waitErr := cmd.Wait()
	waited = true
	code := cmd.ProcessState.ExitCode()
	switch {
	case ctx.Err() != nil:
		err = ctx.Err()
	case parseErr != nil:
		err = parseErr
	case terminal != nil && terminal["exit_code"] != json.Number(strconv.Itoa(code)):
		err = errors.New("result disagrees with process exit")
	case waitErr != nil:
		err = waitErr
	case automation && terminal == nil:
		err = errors.New("missing terminal result")
	default:
		if terminal != nil && handle != nil {
			return handle(terminal)
		}
		return nil
	}
	return &SyqError{ExitCode: code, Stderr: string(stderr), Errors: errorEvents, Result: terminal, Cause: err}
}

func readRecords(r io.Reader, consume Handler) error {
	reader := bufio.NewReader(r)
	for line := 1; ; line++ {
		data, err := reader.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if len(data) != 0 {
			var event Event
			decoder := json.NewDecoder(bytes.NewReader(data))
			decoder.UseNumber()
			if !utf8.Valid(data) || decoder.Decode(&event) != nil || event == nil ||
				len(bytes.Trim(data[decoder.InputOffset():], " \r\n\t")) != 0 {
				return fmt.Errorf("invalid NDJSON at line %d", line)
			}
			if err := consume(event); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

func recordType(e Event, command string, seq int) (string, error) {
	kind, ok := e["type"].(string)
	if !ok || e["schema"] != "syq.automation" || e["schema_version"] != json.Number("4") ||
		e["seq"] != json.Number(strconv.Itoa(seq)) || (kind == "run") != (seq == 0) {
		return "", fmt.Errorf("invalid automation envelope at sequence %d", seq)
	}
	switch kind {
	case "run":
		if e["mode"] != command {
			return "", errors.New("unexpected run mode")
		}
	case "result":
		status, _ := e["status"].(string)
		codes := map[string]json.Number{"success": "0", "failed": "1", "aborted": "1", "partial": "23", "refused": "25"}
		code, ok := codes[status]
		if !ok || code != e["exit_code"] || (command == "rm" && (e["mode"] != "rm" || status == "aborted" || status == "refused")) {
			return "", errors.New("invalid terminal result")
		}
	case "progress", "error", "operation_result", "trace", "selection_result", "removal_trace", "removal_result", "stream_result", "stream_ready":
	default:
		return "", nil
	}
	for _, key := range []string{"src", "dst", "path", "diagnostic_for"} {
		if field, ok := e[key]; ok && !taggedPath(field) {
			return "", fmt.Errorf("invalid tagged path: %s", key)
		}
	}
	if kind == "stream_result" {
		for _, key := range []string{"source", "destination"} {
			endpoint, _ := e[key].(map[string]any)
			if field, ok := endpoint["path"]; ok && !taggedPath(field) {
				return "", fmt.Errorf("invalid tagged path: %s.path", key)
			}
		}
	}
	return kind, nil
}

func taggedPath(field any) bool {
	path, _ := field.(map[string]any)
	_, text := path["value"].(string)
	return text && (path["encoding"] == "utf-8" || path["encoding"] == "base64")
}
