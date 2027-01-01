// Takes the reports that people send from the form in public/, which
// Cloudflare serves without calling this. It stores what the form shows and
// the day, and nothing else about the sender.

const MAX_BODY = 16 * 1024;
const MAX_REPORTS_PER_DAY = 1000;
const MAX_MAILS_PER_DAY = 20;

// What a report can hold, with the most characters and, for what syq knows
// and people cannot edit, the characters that it uses.
const FIELDS = {
  event: [40, /^[a-z][a-z0-9-]*$/],
  place: [200, /^[\w./:@+-]*$/],
  details: [1000, /^[\w.,:/@+ -]*$/],
  version: [100, /^[\w.+-]*$/],
  command: [1000, /^[\w.,:/@+= -]*$/],
  system: [40, /^[\w-]*$/],
  variables: [1000, /^[\w ,]*$/],
  message: [2000],
  stack: [1000, /^[\w-]*$/],
  answer: [300],
  comment: [8000],
  contact: [200],
};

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
    const today = await env.DB.prepare(
      "SELECT COUNT(*) AS reports, COALESCE(SUM(mailed), 0) AS mails FROM reports WHERE day = ?1",
    ).bind(day).first();
    if (today.reports >= MAX_REPORTS_PER_DAY) return say(503, "too many reports today");
    const same = await env.DB.prepare(
      "SELECT COUNT(*) AS reports FROM reports WHERE event = ?1 AND version IS ?2 AND place IS ?3",
    ).bind(report.event, report.version, report.place).first();
    const news = same.reports === 0 || report.comment || report.contact;
    const mail = Boolean(news) && today.mails < MAX_MAILS_PER_DAY;

    const names = Object.keys(FIELDS);
    await env.DB.prepare(
      `INSERT INTO reports (day, mailed, ${names.join(", ")})
       VALUES (?1, ?2, ${names.map((_, i) => `?${i + 3}`).join(", ")})`,
    ).bind(day, mail ? 1 : 0, ...names.map((name) => report[name])).run();
    if (mail) {
      // The report is stored, so the sender need not know if this fails.
      ctx.waitUntil(
        env.EMAIL.send(message(report, same.reports + 1, env)).catch((error) =>
          console.error("cannot send mail about a report:", error.message),
        ),
      );
    }
    return say(200, "thank you");
  },
};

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
    const value = sent[name] ?? "";
    if (typeof value !== "string" || value.length > most) return null;
    if (allowed && value && !allowed.test(value)) return null;
    report[name] = value.trim() || null;
  }
  return report;
}

function message(report, number, env) {
  const where = (report.place ? ` at ${report.place}` : "") + (report.version ? ` in ${report.version}` : "");
  const lines = Object.keys(FIELDS)
    .filter((name) => report[name])
    .map((name) => `${name}: ${report[name]}`);
  return {
    from: { name: "syq reports", email: env.MAIL_FROM },
    to: env.MAIL_TO,
    subject: `syq: ${report.event}${where}`,
    text: `${lines.join("\n")}\n\nReport ${number} of this.\n`,
  };
}
