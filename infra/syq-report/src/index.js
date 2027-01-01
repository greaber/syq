// Takes the reports that people send from the form in public/, which
// Cloudflare serves without calling this. It stores what the form shows and
// the day, and nothing else about the sender.

const MAX_BODY = 64 * 1024;
const MAX_REPORTS_PER_DAY = 1000;
const MAX_MAILS_PER_DAY = 20;

// What a report can hold, with the most characters. The page lets through no
// link that has more. The patterns are for the subject of an email. Anybody
// can write the rest, whatever syq and the page put there.
const FIELDS = {
  event: [40, /^[a-z][a-z0-9-]*$/],
  place: [200, /^[\w./@+:-]*$/],
  details: [5000],
  version: [100, /^[\w.+-]*$/],
  command: [5000],
  system: [5000],
  variables: [8000],
  message: [5000],
  stack: [5000],
  answer: [300],
  comment: [8000],
  contact: [200],
};
const NAMES = Object.keys(FIELDS);

// One statement, so that reports that come at once count each other. An email
// is due for an event that none told of yet, and when somebody wrote something.
const STORE = `
  INSERT INTO reports (day, mailed, ${NAMES.join(", ")})
  SELECT :day, today.mails < ${MAX_MAILS_PER_DAY} AND (:comment IS NOT NULL OR :contact IS NOT NULL OR NOT EXISTS (
      SELECT 1 FROM reports WHERE event = :event AND version IS :version AND place IS :place AND mailed)),
    ${NAMES.map((name) => `:${name}`).join(", ")}
  FROM (SELECT COUNT(*) AS reports, COALESCE(SUM(mailed), 0) AS mails FROM reports WHERE day = :day) AS today
  WHERE today.reports < ${MAX_REPORTS_PER_DAY}
  RETURNING id, mailed`;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname !== "/send") return say(404, "not found");
    if (request.method !== "POST") return say(405, "method not allowed");
    // Other sites cannot make their visitors send reports.
    if (request.headers.get("origin") !== url.origin) return say(403, "forbidden");
    // The address is only the limiter's key. It is not stored.
    const key = request.headers.get("cf-connecting-ip") || "";
    if (!(await env.LIMITER.limit({ key })).success) return say(429, "too many reports");

    const report = check(await body(request));
    if (!report) return say(400, "not a report");
    const day = new Date().toISOString().slice(0, 10);
    const stored = await query(env, STORE, { ...report, day }).first();
    if (!stored) return say(503, "too many reports today");
    if (stored.mailed) ctx.waitUntil(tell(env, stored.id, report));
    return say(200, "thank you");
  },
};

// D1 knows parameters only by number.
function query(env, sql, values) {
  const used = [];
  const numbered = sql.replace(/:(\w+)/g, (_, name) => {
    if (!used.includes(name)) used.push(name);
    return `?${used.indexOf(name) + 1}`;
  });
  return env.DB.prepare(numbered).bind(...used.map((name) => values[name]));
}

// The report is stored, so the sender need not know if this fails. The next
// report of the event then sends an email.
async function tell(env, id, report) {
  try {
    await env.EMAIL.send(message(id, report, env));
  } catch (error) {
    console.error(`cannot send mail about report ${id}:`, String(error));
    await query(env, "UPDATE reports SET mailed = 0 WHERE id = :id", { id }).run();
  }
}

function say(status, text) {
  return new Response(text, { status, headers: { "cache-control": "no-store" } });
}

// The text of a request, or null if it is too long.
async function body(request) {
  if (!request.body) return null;
  const decoder = new TextDecoder();
  let text = "";
  let size = 0;
  for await (const chunk of request.body) {
    size += chunk.byteLength;
    if (size > MAX_BODY) return null;
    text += decoder.decode(chunk, { stream: true });
  }
  return text + decoder.decode();
}

// A report with all of FIELDS, where those left out are null. Null if it
// holds anything else.
export function check(text) {
  let sent;
  try {
    sent = JSON.parse(text);
  } catch {
    return null;
  }
  if (sent === null || typeof sent !== "object" || !sent.event) return null;
  if (Object.keys(sent).some((name) => !Object.hasOwn(FIELDS, name))) return null;
  const report = {};
  for (const [name, [most, allowed]] of Object.entries(FIELDS)) {
    if (typeof (sent[name] ?? "") !== "string") return null;
    // A terminal that shows a report would obey control characters.
    const value = (sent[name] ?? "").replace(/[^\P{Cc}\n\t]/gu, " ");
    if (value.length > most || (allowed && value && !allowed.test(value))) return null;
    report[name] = value.trim() || null;
  }
  return report;
}

function message(id, report, env) {
  const place = report.place ? ` at ${report.place}` : "";
  const version = report.version ? ` in ${report.version}` : "";
  const lines = NAMES.filter((name) => report[name]).map((name) => `${name}: ${report[name]}`);
  return {
    from: { name: "syq reports", email: env.MAIL_FROM },
    to: env.MAIL_TO,
    subject: `syq: ${report.event}${place}${version}`,
    text: `${lines.join("\n")}\n\nReport ${id}\n`,
  };
}
