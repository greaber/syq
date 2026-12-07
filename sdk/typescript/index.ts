import { spawn } from "node:child_process";
import type { Readable } from "node:stream";
import { options } from "./options.ts";
import type { CopyOptions, FindOptions, LsOptions, RmOptions } from "./options.ts";

export type { CopyOptions, FindOptions, LsOptions, RmOptions } from "./options.ts";
export type Event = Record<string, unknown>;

export class SyqError extends Error {
  readonly exitCode: number | null;
  readonly stderr: string;
  readonly errors: readonly Event[];
  readonly result?: Event;

  constructor(message: string, exitCode: number | null, stderr: string, errors: Event[], result?: Event) {
    super(message);
    this.name = "SyqError";
    this.exitCode = exitCode;
    this.stderr = stderr;
    this.errors = errors;
    this.result = result;
  }
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function parseLine(bytes: Buffer): Event {
  const text = utf8.decode(bytes);
  const event = JSON.parse(text, (_key: string, value: unknown, ctx?: { source?: string }) => {
    if (typeof value === "number" && !Number.isSafeInteger(value) && ctx?.source && /^-?\d+$/.test(ctx.source)) {
      return BigInt(ctx.source);
    }
    return value;
  });
  if (event === null || typeof event !== "object" || Array.isArray(event)) {
    throw new Error("expected a JSON object");
  }
  return event;
}

export async function* parseNDJSON(chunks: AsyncIterable<Uint8Array>): AsyncGenerator<Event> {
  let parts: Buffer[] = [];
  let line = 1;
  function record(): Event {
    try {
      return parseLine(parts.length === 1 ? parts[0] : Buffer.concat(parts));
    } catch (error) {
      throw new Error("Invalid NDJSON at line " + line + ": " + String(error));
    }
  }
  for await (const chunk of chunks) {
    const bytes = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    let start = 0;
    for (let end = bytes.indexOf(10); end !== -1; end = bytes.indexOf(10, start)) {
      parts.push(bytes.subarray(start, end));
      yield record();
      parts = [];
      line++;
      start = end + 1;
    }
    if (start < bytes.length) parts.push(bytes.subarray(start));
  }
  if (parts.length) yield record();
}

type Command = keyof typeof options;

function argument(value: unknown): string {
  if (typeof value !== "string" || !value.isWellFormed() || value.includes("\0")) {
    throw new TypeError("expected text without unpaired surrogates or NUL");
  }
  return value;
}

const destinationFlags = new Set(["--to", "--into", "--into-new", "--into-existing", "--as", "--as-new", "--as-existing"]);

function argumentsFor(command: Command, fields: object, paths: readonly string[]): string[] {
  const args: string[] = [command];
  const destination: string[] = [];
  const specs: Record<string, readonly [string, string]> = options[command];
  for (const [key, value] of Object.entries(fields)) {
    if (!Object.hasOwn(specs, key)) throw new TypeError("unknown " + command + " option: " + key);
    if (value === undefined) continue;
    if (key === "mapping" && value === "-") throw new TypeError("mapping needs a manifest file");
    const [flag, kind] = specs[key];
    const target = command === "cp" && destinationFlags.has(flag) ? destination : args;
    if (kind === "switch") {
      if (typeof value !== "boolean") throw new TypeError(flag + " needs a boolean");
      if (value) target.push(flag);
    } else if (kind === "integer") {
      if (!Number.isSafeInteger(value) || value < 0) throw new TypeError(flag + " needs a nonnegative safe integer");
      target.push(flag + "=" + value);
    } else {
      for (const item of kind === "list" && Array.isArray(value) ? value : [value]) {
        target.push(flag + "=" + argument(item));
      }
    }
  }
  args.push(...destination);
  if (command === "cp" || command === "rm") args.push("--results-fd=3");
  else {
    if (!Array.isArray(paths)) throw new TypeError("paths must be an array");
    args.push("--json", "--", ...paths.map(argument));
  }
  return args;
}

const statuses = new Map([["success", 0], ["failed", 1], ["aborted", 1], ["partial", 23], ["refused", 25]]);
const known = new Set(["run", "result", "error", "progress", "operation_result", "trace",
  "selection_result", "removal_trace", "removal_result", "stream_result", "stream_ready"]);

function validate(event: Event, command: Command, seq: number, dryRun: boolean): void {
  if (event.schema !== "syq.automation" || event.schema_version !== 4 || event.seq !== seq ||
      typeof event.type !== "string" || (event.type === "run") !== (seq === 0)) {
    throw new Error("invalid automation envelope at sequence " + seq);
  }
  if (event.type === "run" && event.mode !== command) throw new Error("unexpected run mode");
  if ((event.type === "run" || event.type === "result") && event.dry_run !== dryRun) {
    throw new Error(event.type + " dry_run disagrees with " + (event.type === "run" ? "request" : "run"));
  }
  if (event.type === "result") {
    if (typeof event.status !== "string" || !statuses.has(event.status) ||
        statuses.get(event.status) !== event.exit_code ||
        (command === "rm" && (event.mode !== "rm" || ["aborted", "refused"].includes(event.status)))) {
      throw new Error("invalid terminal result");
    }
  }
  if (!known.has(event.type)) return;
  function checkPath(field: unknown) {
    const path = field as { encoding?: unknown; value?: unknown } | null;
    if ((path?.encoding !== "utf-8" && path?.encoding !== "base64") || typeof path.value !== "string") {
      throw new Error("invalid tagged path");
    }
  }
  for (const key of ["src", "dst", "path", "diagnostic_for"]) {
    if (key in event) checkPath(event[key]);
  }
  if (event.type === "stream_result") {
    for (const key of ["source", "destination"]) {
      const endpoint = event[key];
      if (endpoint && typeof endpoint === "object" && "path" in endpoint) checkPath(endpoint.path);
    }
  }
}

export class Client {
  readonly syqPath: string;

  constructor(config: { syqPath?: string } = {}) {
    this.syqPath = argument(config.syqPath ?? (process.env.SYQ_PATH || "syq"));
  }

  copy(fields: CopyOptions, signal?: AbortSignal) { return this.run("cp", fields, [], signal); }
  rm(fields: RmOptions, signal?: AbortSignal) { return this.run("rm", fields, [], signal); }
  ls(paths: readonly string[] = [], fields: LsOptions = {}, signal?: AbortSignal) {
    return this.run("ls", fields, paths, signal);
  }
  find(paths: readonly string[] = [], fields: FindOptions = {}, signal?: AbortSignal) {
    return this.run("find", fields, paths, signal);
  }

  private run(command: Command, fields: object, paths: readonly string[], signal?: AbortSignal) {
    const diagnostics = { tail: Buffer.alloc(0) };
    const events = this.events(command, fields, paths, diagnostics, signal);
    return Object.defineProperty(events, "stderr", {
      get: () => diagnostics.tail.toString(),
    }) as AsyncGenerator<Event> & { readonly stderr: string };
  }

  private async *events(command: Command, fields: object, paths: readonly string[],
                        diagnostics: { tail: Buffer }, signal?: AbortSignal): AsyncGenerator<Event> {
    signal?.throwIfAborted();
    const automation = command === "cp" || command === "rm";
    const args = argumentsFor(command, fields, paths);
    const dryRun = args.includes("--dry-run");
    const child = spawn(this.syqPath, args, {
      detached: true,
      stdio: ["ignore", automation ? "ignore" : "pipe", "pipe", automation ? "pipe" : "ignore"],
    });
    let startError: Error | undefined;
    child.on("error", (error) => { startError = error; });
    let closed = false;
    const completion = new Promise<number | null>((resolve) => {
      child.once("close", (code) => { closed = true; resolve(startError ? null : code); });
    });
    if (!child.stderr) {
      // Node cannot create stdio when the host runs out of descriptors.
      await completion;
      throw new SyqError(startError?.message ?? "missing child stderr", null, "", []);
    }
    const records = (automation ? child.stdio[3] : child.stdout) as Readable;
    child.stderr!.on("data", (chunk: Buffer) => {
      diagnostics.tail = Buffer.concat([diagnostics.tail, chunk]).subarray(-8192);
    });
    let stopping: Promise<void> | undefined;
    let stopError: Error | undefined;
    function signalGroup(sig: NodeJS.Signals) {
      if (child.pid === undefined) return;
      try {
        process.kill(-child.pid, sig);
      } catch (error) {
        const cause = error as NodeJS.ErrnoException;
        if (cause.code !== "ESRCH" && cause.code !== "EPERM") stopError = cause;
      }
    }
    function stop() {
      if (closed || stopping) return;
      signalGroup("SIGTERM");
      stopping = new Promise((resolve) => {
        setTimeout(() => {
          signalGroup("SIGKILL");
          // A detached descendant may still hold either pipe open.
          records.destroy();
          child.stderr!.destroy();
          resolve();
        }, 250);
      });
    }

    const errors: Event[] = [];
    let terminal: Event | undefined;
    signal?.addEventListener("abort", stop, { once: true });
    try {
      let seq = 0;
      for await (const event of parseNDJSON(records)) {
        signal?.throwIfAborted();
        if (automation) {
          if (terminal) throw new Error("record follows terminal result");
          validate(event, command, seq++, dryRun);
          if (event.type === "result") { terminal = event; continue; }
          if (event.type === "error") errors.push(event);
          if (!known.has(event.type as string)) continue;
        } else if (typeof event.path !== "string") {
          throw new Error("listing entry has no path");
        }
        yield event;
      }
      const code = await completion;
      signal?.throwIfAborted();
      if (startError) throw startError;
      if (terminal && terminal.exit_code !== code) throw new Error("result disagrees with process exit");
      if (code !== 0) throw new Error("syq " + command + " failed (" + (code ?? child.signalCode) + ")");
      if (automation && !terminal) throw new Error("missing terminal result");
      if (terminal) yield terminal;
    } catch (error) {
      stop();
      const code = await completion;
      signal?.throwIfAborted();
      throw new SyqError((startError ?? error as Error).message, code, diagnostics.tail.toString(), errors, terminal);
    } finally {
      signal?.removeEventListener("abort", stop);
      stop();
      await completion;
      await stopping;
      if (stopError) throw stopError;
    }
  }
}
