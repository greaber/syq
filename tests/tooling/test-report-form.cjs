const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const test = require('node:test');

const infra = path.join(__dirname, '../../infra/syq-report');
const SITE = 'https://report.example';
const LISTING = '#s3-listing-order;service=google;page=17;range=4;syq=0.12.0;cp;linux-x86_64';

// The part of D1 that the worker uses, on a database with the real schema.
function service({ mailFails = false, limited = false } = {}) {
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
    DB: { prepare: sql => ({ bind: (...values) => ({
      first: async () => db.prepare(sql).get(...values),
      run: async () => db.prepare(sql).run(...values),
    }) }) },
    LIMITER: { limit: async ({ key }) => { limits.push(key); return { success: !limited }; } },
    EMAIL: { send: async mail => { if (mailFails) throw new Error('no mail'); mails.push(mail); } },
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
  assert.equal(listing.event, 's3-listing-order');
  assert.match(listing.what, /another order/);
  assert.match(listing.question, /bucket/);
  assert.equal(listing.details, 'service google, page 17, range 4');
  assert.deepEqual([listing.version, listing.command, listing.system], ['0.12.0', 'cp', 'linux-x86_64']);
  // Some programs encode what they consider special when they pass a link on.
  assert.deepEqual(parse('#' + encodeURIComponent(LISTING.slice(1))), listing);

  const crash = parse('#panic;tokio-1.48.0/src/runtime/park.rs:12;syq=0.12.0+dev.0123456789ab.dirty;helper;macos-aarch64');
  assert.equal(crash.event, 'panic tokio-1.48.0/src/runtime/park.rs:12');
  assert.equal(crash.what, 'syq crashed');
  assert.equal(crash.details, '');
  assert.equal(crash.version, '0.12.0+dev.0123456789ab.dirty');
});

test('a newer syq can link to an event that the page does not know', async () => {
  const { parse } = await import(path.join(infra, 'public/report.js'));
  for (const name of ['copy-stuck', 'constructor']) {
    const report = parse(`#${name};left=3;syq=9.0.0;cp;linux-x86_64`);
    assert.equal(report.event, name);
    assert.equal(typeof report.what, 'string');
    assert.equal(report.question, undefined);
  }
});

test('a link cannot put its own text on the page', async () => {
  const { parse } = await import(path.join(infra, 'public/report.js'));
  for (const hash of ['', '#', '#syq=0.12.0;cp;linux-x86_64', '#panic;call%20this%20number', '#panic;<b>', '#%',
    '#Panic', `#panic;${'x'.repeat(200)}`, `#panic${';a=1'.repeat(400)}`]) {
    assert.equal(parse(hash), null, hash);
  }
});

test('what the page sends from a link is accepted, with and without the optional parts', async () => {
  const { parse } = await import(path.join(infra, 'public/report.js'));
  const { post, rows } = service();
  const { event, details, version, command, system, question } = parse(LISTING);
  assert.equal(await post({ event, details, version, command, system, answer: `${question} don't know`, comment: ' It was\na test ', contact: '' }), 200);
  assert.equal(await post({ event, comment: '', contact: '' }), 200);
  const [full, bare] = rows();
  const day = new Date().toISOString().slice(0, 10);
  assert.ok(full.day <= day);
  assert.deepEqual({ ...full, day }, { id: 1, day, event, details, version, command, system,
    answer: `${question} don't know`, comment: 'It was\na test', contact: null, mailed: 1 });
  assert.deepEqual({ ...bare, day }, { id: 2, day, event, details: null, version: null, command: null, system: null,
    answer: null, comment: null, contact: null, mailed: 1 });
});

test('nothing about the sender is stored but what the form holds', async () => {
  const { db, limits, post } = service();
  await post({ event: 'panic src/a.rs:1' });
  assert.deepEqual(limits, ['192.0.2.7']);
  const stored = JSON.stringify(db.prepare('SELECT * FROM reports').all());
  assert.ok(!stored.includes('192.0.2.7') && !stored.includes('a browser'), stored);
});

test('an email tells of a new event, a new version and a comment, and not of repeats', async () => {
  const { db, mails, post } = service();
  const event = 'panic src/a.rs:1';
  await post({ event, version: '0.12.0' });
  await post({ event, version: '0.12.0' });
  assert.equal(mails.length, 1);
  assert.equal(mails[0].to, 'me@example.org');
  assert.equal(mails[0].subject, 'syq: unexpected panic src/a.rs:1 in 0.12.0');
  await post({ event, version: '0.13.0' });
  await post({ event, version: '0.12.0', comment: 'It stops\neach time' });
  await post({ event, version: '0.12.0', contact: 'someone@example.org' });
  await post({ event: 'panic src/a.rs:2', version: '0.12.0' });
  assert.equal(mails.length, 5);
  assert.match(mails[2].text, /It stops\neach time[^]*Report 3 of this event in 0\.12\.0/);
  const counts = db.prepare('SELECT event, version, reports, comments FROM report_counts ORDER BY event, version').all();
  assert.deepEqual(counts.map(row => Object.values(row)), [
    ['panic src/a.rs:1', '0.12.0', 4, 1], ['panic src/a.rs:1', '0.13.0', 1, 0], ['panic src/a.rs:2', '0.12.0', 1, 0]]);
});

test('a flood of reports neither fills the inbox nor the database', async () => {
  const { db, mails, post } = service();
  for (let i = 0; i < 25; i += 1) assert.equal(await post({ event: 'panic', comment: `${i}` }), 200);
  assert.equal(mails.length, 20);
  db.exec(`WITH RECURSIVE n(i) AS (SELECT 26 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
    INSERT INTO reports (day, event, mailed) SELECT (SELECT day FROM reports LIMIT 1), 'panic', 0 FROM n`);
  assert.equal(await post({ event: 'panic' }), 503);
  assert.equal(await service({ limited: true }).post({ event: 'panic' }), 429);
});

test('a report arrives when the email cannot be sent', async t => {
  t.mock.method(console, 'error', () => {});
  const { post, rows } = service({ mailFails: true });
  assert.equal(await post({ event: 'panic', comment: 'private words' }), 200);
  assert.equal(rows().length, 1);
  assert.equal(console.error.mock.callCount(), 1);
  assert.ok(!console.error.mock.calls[0].arguments.join(' ').includes('private words'));
});

test('anything else is refused and not stored', async () => {
  const { post, rows } = service();
  const event = 'panic';
  for (const report of ['', 'null', '[]', '{', {}, { event: '' }, { event: 7 }, { event: 'Two words' }, { event, extra: 'x' },
    { event, details: 'a\nb' }, { event, version: ['1'] }, { event, command: 'x'.repeat(41) },
    { event, comment: 'x'.repeat(8001) }, { event, comment: 'é'.repeat(8193) }]) {
    assert.equal(await post(report), 400, JSON.stringify(report).slice(0, 60));
  }
  assert.equal(await post({ event }, { origin: 'https://elsewhere.example' }), 403);
  assert.equal(await post({ event }, { method: 'GET' }), 405);
  assert.equal(await post({ event }, { at: '/' }), 404);
  assert.deepEqual(rows(), []);
});
