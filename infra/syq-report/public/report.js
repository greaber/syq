// Fills in the form from the part of the address after "#", which browsers
// do not send. This must not send it either until somebody presses Send: syq
// and the page promise that. syq prints such links:
//
//   #EVENT;NAME=NUMBER-OR-WORD;...;syq=VERSION;COMMAND;SYSTEM
//
// A word without a value, before "syq=", says more exactly which event it was,
// as the place of a crash does. Released versions of syq keep printing what
// they know, so this has to go on reading it.

// What to tell people about an event, and what to ask them. An event that is
// not here is shown by its name.
const EVENTS = {
  "s3-listing-order": {
    what: "An S3 service listed names in another order than syq relies on",
    question: "Was anything writing to or deleting from the bucket at the time?",
  },
  panic: { what: "syq crashed" },
};

// What a link says, or null if syq did not print it like this. The words are
// limited so that a link cannot put sentences of its own on this page.
export function parse(hash) {
  let words;
  try {
    words = decodeURIComponent(hash.replace(/^#/, "")).split(";").filter(Boolean);
  } catch {
    return null;
  }
  if (hash.length > 1200 || !words.every((word) => /^[\w.:/@+=-]{1,120}$/.test(word))) return null;
  const end = words.findIndex((word) => word.startsWith("syq="));
  const about = end < 0 ? words : words.slice(0, end);
  const [version, command, system] = end < 0 ? [] : words.slice(end);
  const event = about.filter((word) => !word.includes("="));
  if (!/^[a-z][a-z0-9-]*$/.test(event[0] ?? "")) return null;
  const known = Object.hasOwn(EVENTS, event[0]) ? EVENTS[event[0]] : {};
  return {
    event: event.join(" "),
    what: known.what ?? "Something that syq didn't expect",
    question: known.question,
    details: about.filter((word) => word.includes("=")).map((word) => word.replace("=", " ")).join(", "),
    version: version?.slice("syq=".length),
    command,
    system,
  };
}

function line(title, ...value) {
  const row = document.createElement("div");
  const heading = document.createElement("dt");
  heading.textContent = title;
  const text = document.createElement("dd");
  text.append(...value);
  row.append(heading, text);
  return row;
}

function start() {
  const find = (id) => document.getElementById(id);
  addEventListener("hashchange", () => location.reload());
  const report = parse(location.hash);
  if (!report) {
    find("no-report").hidden = false;
    return;
  }
  const form = find("report");
  const code = document.createElement("code");
  code.textContent = report.event;
  find("lines").append(line("What happened", `${report.what} `, code));
  if (report.details) find("lines").append(line("Details", report.details));
  const ran = [report.version, report.command].filter(Boolean).join(", ");
  if (ran) find("lines").append(line("syq", ran));
  if (report.system) {
    find("system-line").hidden = false;
    find("system-name").textContent = report.system;
  }
  if (report.question) {
    find("question").hidden = false;
    find("question").querySelector("legend").textContent = report.question;
  }
  form.hidden = false;

  form.addEventListener("submit", async (submitted) => {
    submitted.preventDefault();
    const { event, details, version, command } = report;
    const sent = { event, details, version, command, comment: find("comment").value, contact: find("contact").value };
    if (report.system && find("system").checked) sent.system = report.system;
    const answer = form.elements.answer.value;
    if (answer) sent.answer = `${report.question} ${answer}`;
    const button = form.querySelector("button");
    button.disabled = true;
    find("failed").hidden = true;
    let problem = "We couldn't be reached.";
    try {
      const response = await fetch("/send", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(sent),
      });
      if (response.ok) {
        form.hidden = true;
        find("sent").hidden = false;
        find("sent").focus();
        return;
      }
      if (response.status === 429) problem = "Too many reports came from your network.";
      else problem = "Something went wrong on our side.";
    } catch {
      // The browser could not send it.
    }
    find("failed").textContent = `Your report was not sent. ${problem} Please try again in a minute.`;
    find("failed").hidden = false;
    button.disabled = false;
  });
}

if (typeof document !== "undefined") start();
