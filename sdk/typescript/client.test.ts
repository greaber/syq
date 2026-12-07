import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { Client, parseNDJSON, SyqError } from "./index.ts";
import { options } from "./options.ts";

async function directory(t: TestContext) {
  const dir = await mkdtemp(join(tmpdir(), "syq-sdk-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function stub(t: TestContext, source: string) {
  const dir = await directory(t);
  const syqPath = join(dir, "test syq.mjs");
  await writeFile(syqPath, "#!" + process.execPath + "\n" + source, { mode: 0o755 });
  return new Client({ syqPath });
}

test("generated option maps match the four command inventories", async () => {
  const inventory = JSON.parse(await readFile(new URL("../python/native-api.json", import.meta.url), "utf8"));
  assert.equal(inventory.schema, 1);
  for (const [command, specs] of Object.entries(options)) {
    const flags = Object.values(specs).map(([flag]) => flag.slice(2));
    assert.deepEqual(flags, inventory.commands[command].python.filter((name: string) => name !== "results"));
  }
});

test("NDJSON handles every byte boundary, exact integers and a final line without LF", async () => {
  async function* bytes() {
    for (const byte of Buffer.from('{"name":"あ"}\r\n{"size":18446744073709551615}')) yield Buffer.from([byte]);
  }
  assert.deepEqual(await Array.fromAsync(parseNDJSON(bytes())), [{ name: "あ" }, { size: 18446744073709551615n }]);
});

test("serializes literal values, explicit zero and switches on the results descriptor", async (t) => {
  const client = await stub(t, [
    'import {writeSync} from "node:fs";',
    'const envelope = {schema:"syq.automation", schema_version:4};',
    'for (const record of [{type:"run",seq:0,mode:"cp",args:process.argv.slice(2)},',
    '{type:"result",seq:1,status:"success",exit_code:0}]) writeSync(3, JSON.stringify({...envelope,...record})+"\\n");',
    'console.log("human output");',
  ].join("\n"));
  const events = await Array.fromAsync(client.copy({
    src: ["-f", "$(touch x); *"], into: "x y", dryRun: true, hash: false, maxDelete: 0,
  }));
  assert.deepEqual(events[0].args, ["cp", "--src=-f", "--src=$(touch x); *", "--into=x y", "--dry-run", "--max-delete=0", "--results-fd=3"]);
  assert.equal(events.at(-1)?.status, "success");
  await assert.rejects(Array.fromAsync(client.copy({ dryRun: "false" } as never)), /boolean/);
  await assert.rejects(Array.fromAsync(client.copy({ dryrun: true } as never)), /unknown cp option/);
  await assert.rejects(Array.fromAsync(client.rm({ src: "\uD800" })), /surrogates/);
});

test("partial copy preserves the native error event and exit status", async (t) => {
  const fixture = new URL("../../tests/fixtures/automation/partial.ndjson", import.meta.url);
  const client = await stub(t, [
    'import {readFileSync, writeSync} from "node:fs";',
    "writeSync(3, readFileSync(new URL(" + JSON.stringify(fixture.href) + ")));",
    'console.error("copy diagnostic"); process.exitCode = 23;',
  ].join("\n"));
  await assert.rejects(Array.fromAsync(client.copy({})), (e) => {
    assert.ok(e instanceof SyqError);
    assert.equal(e.exitCode, 23);
    assert.equal(e.stderr, "copy diagnostic\n");
    assert.equal(e.errors[0].os_kind, "not_found");
    assert.equal(e.result?.status, "partial");
    return true;
  });
});

test("malformed listings and incomplete or incompatible automation streams fail", async (t) => {
  const client = await stub(t, 'console.log(\'{"path":"ok"}\\nbroken\');');
  const stream = client.ls();
  assert.equal((await stream.next()).value?.path, "ok");
  await assert.rejects(stream.next(), /line 2/);
  const fixture = new URL("../../tests/fixtures/automation/success.ndjson", import.meta.url);
  const lines = (await readFile(fixture, "utf8")).trimEnd().split("\n");
  for (const [records, pattern] of [
    [lines.slice(0, -1), /missing terminal/],
    [[lines[0].replace('"schema_version":4', '"schema_version":99')], /invalid automation envelope/],
    [[lines[0], lines[0]], /sequence 1/],
    [[...lines, lines[0]], /follows terminal/],
    [[...lines.slice(0, -1), lines.at(-1)!.replace('"exit_code":0', '"exit_code":23').replace('"success"', '"partial"')], /disagrees with process exit/],
  ] as const) {
    const client = await stub(t, 'import {writeSync} from "node:fs"; writeSync(3, ' + JSON.stringify(records.join("\n") + "\n") + ");");
    await assert.rejects(Array.fromAsync(client.copy({})), pattern);
  }
  const aborted = AbortSignal.abort();
  await assert.rejects(Array.fromAsync(client.ls([], {}, aborted)), { name: "AbortError" });
  const missing = new Client({ syqPath: join(await directory(t), "missing") });
  await assert.rejects(Array.fromAsync(missing.rm({})), (e) => e instanceof SyqError && e.exitCode === null);
});

test("abort and early iteration exit stop the process group", { timeout: 5000 }, async (t) => {
  const client = await stub(t, [
    'import {spawn} from "node:child_process";',
    'spawn(process.execPath, ["-e", "setTimeout(()=>{}, 10000)"], {stdio:"inherit"});',
    'console.log(JSON.stringify({path:"ready", pid:process.pid}));',
    'setInterval(()=>{},10000);',
  ].join("\n"));
  for (const abort of [true, false]) {
    const controller = new AbortController();
    const stream = client.find([], {}, controller.signal);
    const { value } = await stream.next();
    if (abort) {
      const reading = stream.next();
      controller.abort();
      await assert.rejects(reading, { name: "AbortError" });
    } else await stream.return(undefined);
    assert.throws(() => process.kill(Number(value?.pid), 0), { code: "ESRCH" });
  }
});

test("local copy, listing and removal with the installed syq", async (t) => {
  const dir = await directory(t);
  const client = new Client();
  await writeFile(join(dir, "-one"), "data");
  const copied = await Array.fromAsync(client.copy({ cwd: dir, src: "-one", as: join(dir, "two") }));
  assert.equal(copied.at(-1)?.status, "success");
  assert.equal(await readFile(join(dir, "two"), "utf8"), "data");
  assert.equal((await Array.fromAsync(client.ls(["-one"], { cwd: dir })))[0].path, "-one");
  assert.equal((await Array.fromAsync(client.find([], { cwd: dir }))).length, 2);
  assert.equal((await Array.fromAsync(client.rm({ cwd: dir, src: "two" }))).at(-1)?.status, "success");
  await assert.rejects(readFile(join(dir, "two")), { code: "ENOENT" });
});
