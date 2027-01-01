const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const test = require('node:test');

const infra = path.join(__dirname, '../../infra/syq-report');
const SITE = 'https://report.example';
const LISTING = '#event=s3-listing-order&at=src/s3/listing.rs:12&service=google&page=17&syq=0.12.0&sys=linux-x86_64&run=find+s3';
// The links that syq's own test has it print.
const printed = name => new URL(fs.readFileSync(path.join(__dirname, '../../src/unexpected', name), 'utf8')).hash;
const CRASH = printed('crash-link.txt');
const SURPRISE = printed('surprise-link.txt');

// The part of D1 that the worker uses, on a database with the real schema.
function service({ limited = false } = {}) {
  const db = new DatabaseSync(':memory:');
  for (const name of fs.readdirSync(path.join(infra, 'migrations')).sort()) {
    db.exec(fs.readFileSync(path.join(infra, 'migrations', name), 'utf8'));
  }
  const mails = [];
  const waiting = [];
  const limits = [];
  const env = {
    MAIL_FROM: 'report@example.org',
    MAIL_TO: 'me@example.org',
    // Reports that come at once take turns between statements, as at Cloudflare.
    DB: { prepare: sql => ({ bind: (...values) => ({
      first: async () => { await null; return db.prepare(sql).get(...values) ?? null; },
      run: async () => { await null; return db.prepare(sql).run(...values); },
    }) }) },
    LIMITER: { limit: async ({ key }) => { limits.push(key); return { success: !limited }; } },
    EMAIL: { send: async mail => { if (mails.fail) throw new Error('no mail'); mails.push(mail); } },
  };
  const post = async (report, { origin = SITE, method = 'POST', at = '/send' } = {}) => {
    const { default: worker } = await import(path.join(infra, 'src/index.js'));
    const body = method === 'POST' ? (typeof report === 'string' ? report : JSON.stringify(report)) : undefined;
    const headers = { origin, 'cf-connecting-ip': '192.0.2.7', 'user-agent': 'a browser' };
    const response = await worker.fetch(new Request(SITE + at, { method, headers, body }), env,
      { waitUntil: promise => waiting.push(promise) });
    await Promise.all(waiting);
    return response.status;
  };
  const rows = () => db.prepare('SELECT * FROM reports ORDER BY id').all().map(row => ({ ...row }));
  return { db, mails, limits, post, rows };
}

test('a link that syq printed fills in the form', async () => {
  const { parse } = await import(path.join(infra, 'public/report.js'));
  const listing = parse(LISTING);
  assert.match(listing.what, /another order/);
  assert.match(listing.question, /bucket/);
  const { what, question, ...facts } = listing;
  assert.deepEqual(facts, { event: 's3-listing-order', place: 'src/s3/listing.rs:12', details: 'service google, page 17',
    version: '0.12.0', system: 'linux-x86_64', command: 'find s3', variables: undefined });

  const crash = parse(CRASH);
  assert.equal(crash.what, 'syq crashed');
  assert.equal(crash.question, undefined);
  assert.equal(crash.version, '0.13.0+dev.0123456789ab.dirty');
  assert.equal(crash.command, 'cp _ x3 --to ssh --performance-tuning workers=4 --compare hash');
  assert.equal(crash.variables, 'SYQ_DEBUG, TMPDIR');
  assert.equal(crash.message, 'cannot open "/home/me/a&b;c=1":\n<b> 50% é');
  assert.equal(crash.stack, 'mrxqiB-w1_wCzmB9z4B');

  const surprise = parse(SURPRISE);
  assert.match(surprise.what, /another part of an object/);
  assert.equal(surprise.details, 'service google, service other, got-to 99');
  assert.equal(surprise.message, undefined);
});

test('the page describes every event that syq tells of', async () => {
  const { parse } = await import(path.join(infra, 'public/report.js'));
  const src = path.join(__dirname, '../../src');
  const events = fs.readdirSync(src, { recursive: true }).filter(name => name.endsWith('.rs')).flatMap(name =>
    [...fs.readFileSync(path.join(src, name), 'utf8').matchAll(/surprise\(\s*"([a-z0-9-]+)"/g)].map(match => match[1]));
  assert.ok(events.length >= 6, `${events}`);
  for (const event of events) assert.ok(!parse(`#event=${event}`).what.includes(event), event);
});

test('a newer syq can link to an event that the page does not know', async () => {
  const { parse } = await import(path.join(infra, 'public/report.js'));
  for (const name of ['something-newer', 'constructor']) {
    const report = parse(`#event=${name}&left=3&constructor=4&syq=9.0.0`);
    assert.equal(report.event, name);
    assert.equal(report.details, 'left 3, constructor 4');
    assert.ok(report.what.endsWith(name), report.what);
    assert.equal(report.question, undefined);
  }
});

test('a link can put words of its own only into the command and the error text', async () => {
  const { parse } = await import(path.join(infra, 'public/report.js'));
  for (const part of ['event=Call+us', 'event=crash&call+this+number=1', 'event=crash&page=1%0A2', 'event=crash&page=call+us',
    ...['at', 'syq', 'sys', 'env', 'stack'].map(name => `event=crash&${name}=call+us`), 'event=crash&run=a%0Ab',
    '', 'crash', 'syq=0.12.0&sys=linux-x86_64', `event=crash&said=${'x'.repeat(4000)}`]) {
    assert.equal(parse(`#${part}`), null, part.slice(0, 60));
  }
});

test('the service takes the longest links and comments that the page lets through', async () => {
  const { outgoing, parse } = await import(path.join(infra, 'public/report.js'));
  const written = { withMessage: true, setup: true, answer: '', comment: '', contact: '' };
  const { post, rows } = service();
  const long = name => `#event=crash&${name}=`.padEnd(4000, 'x');
  const names = ['said', 'run', 'env', 'stack', 'sys', 'mode'];
  for (const name of names) assert.equal(await post(outgoing(parse(long(name)), written)), 200, name);
  // These grow on the page, which puts spaces between them.
  for (const many of [`#event=crash&env=${','.repeat(3980)}`, `#event=crash${'&a'.repeat(1994)}`]) {
    assert.equal(await post(outgoing(parse(many), written)), 200);
  }
  assert.equal(await post(outgoing(parse('#event=crash&a=1.2,3:4-5'), { ...written, comment: '\u8a9e'.repeat(8000) })), 200);
  assert.equal(rows().length, names.length + 3);
});

test('people can leave out what may be private, and the service takes what the page sends', async () => {
  const { outgoing, parse } = await import(path.join(infra, 'public/report.js'));
  const { post, rows } = service();
  const written = { comment: ' It was\na test ', contact: '' };
  assert.equal(await post(outgoing(parse(CRASH), { ...written, withMessage: true, setup: true, answer: '' })), 200);
  assert.equal(await post(outgoing(parse(CRASH), { comment: '', contact: '', withMessage: false, setup: false, answer: '' })), 200);
  assert.equal(await post(outgoing(parse(LISTING), { comment: '', contact: 'me@example.org', setup: true, answer: "don't know" })), 200);
  const [full, bare, listing] = rows();
  const { place, version, command, system, variables, message, stack } = parse(CRASH);
  const same = { event: 'crash', place, details: null, version, command, stack, answer: null, contact: null, mailed: 1 };
  assert.match(full.day, /^\d{4}-\d\d-\d\d$/);
  assert.deepEqual(full, { id: 1, day: full.day, ...same, system, variables, message, comment: 'It was\na test' });
  assert.deepEqual(bare, { id: 2, day: full.day, ...same, system: null, variables: null, message: null, comment: null, mailed: 0 });
  assert.equal(listing.details, 'service google, page 17');
  assert.equal(listing.answer, `${parse(LISTING).question} don't know`);
});

test('nothing about the sender is stored but what the form holds', async () => {
  const { db, limits, post } = service();
  await post({ event: 'crash' });
  assert.deepEqual(limits, ['192.0.2.7']);
  const stored = JSON.stringify(db.prepare('SELECT * FROM reports').all());
  assert.ok(!stored.includes('192.0.2.7') && !stored.includes('a browser'), stored);
});

test('an email tells of a new event, a new version and a comment, and not of repeats', async () => {
  const { db, mails, post } = service();
  const [event, place, version] = ['crash', 'src/a.rs:1', '0.12.0'];
  await post({ event, place, version });
  await post({ event, place, version });
  assert.equal(mails.length, 1);
  assert.equal(mails[0].to, 'me@example.org');
  assert.equal(mails[0].subject, 'syq: crash at src/a.rs:1 in 0.12.0');
  await post({ event, place, version: '0.13.0' });
  await post({ event, place, version, comment: 'It stops\neach time' });
  await post({ event, place, version, contact: 'someone@example.org' });
  await post({ event, place: 'src/a.rs:2', version });
  assert.equal(mails.length, 5);
  assert.match(mails[2].text, /It stops\neach time[^]*Report 4\n$/);
  const counts = db.prepare('SELECT version, place, reports, comments FROM report_counts ORDER BY version, place').all();
  assert.deepEqual(counts.map(row => Object.values(row)), [
    ['0.12.0', 'src/a.rs:1', 4, 1], ['0.12.0', 'src/a.rs:2', 1, 0], ['0.13.0', 'src/a.rs:1', 1, 0]]);
});

test('a flood of reports neither fills the inbox nor the database', async () => {
  const { db, mails, post } = service();
  for (let i = 0; i < 25; i += 1) assert.equal(await post({ event: 'crash', comment: `${i}` }), 200);
  assert.equal(mails.length, 20);
  db.exec(`WITH RECURSIVE n(i) AS (SELECT 26 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
    INSERT INTO reports (day, event, mailed) SELECT (SELECT day FROM reports LIMIT 1), 'crash', 0 FROM n`);
  assert.equal(await post({ event: 'crash' }), 503);
  assert.equal(await service({ limited: true }).post({ event: 'crash' }), 429);
});

test('reports that come at once count each other', async () => {
  const { mails, post, rows } = service();
  const several = (count, report) => Promise.all(Array.from({ length: count }, () => post(report)));
  assert.deepEqual(await several(3, { event: 'crash' }), [200, 200, 200]);
  assert.equal(mails.length, 1);
  await several(30, { event: 'crash', comment: 'again' });
  assert.equal(mails.length, 20);
  assert.equal(rows().length, 33);
});

test('a report arrives when the email cannot be sent, and the next one tells of the event', async t => {
  t.mock.method(console, 'error', () => {});
  const { mails, post, rows } = service();
  mails.fail = true;
  assert.equal(await post({ event: 'crash', message: 'private words' }), 200);
  assert.deepEqual(rows().map(row => row.mailed), [0]);
  assert.equal(console.error.mock.callCount(), 1);
  assert.ok(!console.error.mock.calls[0].arguments.join(' ').includes('private words'));
  mails.fail = false;
  await post({ event: 'crash' });
  await post({ event: 'crash' });
  assert.equal(mails.length, 1);
});

test('an event that came after the last email of a day is told of later', async () => {
  const { db, mails, post } = service();
  for (let i = 0; i < 20; i += 1) await post({ event: 'crash', comment: `${i}` });
  await post({ event: 'later' });
  assert.equal(mails.length, 20);
  db.exec("UPDATE reports SET day = '2020-01-01'");
  await post({ event: 'later' });
  assert.equal(mails.at(-1).subject, 'syq: later');
});

test('text cannot control a terminal that shows it', async () => {
  const { post, rows } = service();
  await post({ event: 'crash', message: 'a\u001b[2Jb\u009bc\r\n\td é' });
  assert.equal(rows()[0].message, 'a [2Jb c \n\td é');
});

test('anything else is refused and not stored', async () => {
  const { post, rows } = service();
  const event = 'crash';
  for (const report of ['', 'null', '[]', '{', {}, { event: '' }, { event: 7 }, { event: 'Two words' }, { event, extra: 'x' },
    { event, place: 'a\nb' }, { event, place: 'a b' }, { event, version: ['1'] }, { event, version: '1 2' },
    { event, contact: 'x'.repeat(201) }, { event, comment: 'x'.repeat(8001) }, { event, comment: 'é'.repeat(33000) }]) {
    assert.equal(await post(report), 400, JSON.stringify(report).slice(0, 60));
  }
  assert.equal(await post({ event }, { origin: 'https://elsewhere.example' }), 403);
  assert.equal(await post({ event }, { method: 'GET' }), 405);
  assert.equal(await post({ event }, { at: '/' }), 404);
  assert.deepEqual(rows(), []);
});
