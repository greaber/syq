// Fills in the form from the part of the address after "#", which browsers
// do not send. This must not send it either until somebody presses Send: syq
// and the page promise that. syq prints such links:
//
//   #event=s3-listing-order&at=src/s3/listing.rs:12&service=google&page=17&syq=0.12.0&sys=linux-x86_64&run=find+s3
//
// Names that are not in OWN are details of the event. Released versions of
// syq keep printing what they know, so this has to go on reading it.

// What to tell people about an event, and what to ask them. An event that is
// not here is shown by its name.
const EVENTS = {
  "s3-listing-order": {
    what: "An S3 service listed names in another order than syq relies on",
    question: "Was anything writing to or deleting from the bucket at the time?",
  },
  crash: { what: "syq crashed" },
};

const OWN = {
  event: "event",
  at: "place",
  syq: "version",
  sys: "system",
  run: "command",
  env: "variables",
  said: "message",
  stack: "stack",
};

// What a link says, or null if syq did not print it like this. Only the
// message can be free text, so that is all that somebody else's link could
// make this page say, as the error text of a crash.
export function parse(hash) {
  if (hash.length > 4000) return null;
  const report = {};
  const details = [];
  for (const [name, value] of new URLSearchParams(hash.replace(/^#/, ""))) {
    if (name !== "said" && !/^[\w.,:/@+= -]*$/.test(value)) return null;
    if (Object.hasOwn(OWN, name)) report[OWN[name]] = value;
    else if (/^[a-z][a-z0-9-]*$/.test(name)) details.push(`${name} ${value}`);
    else return null;
  }
  if (!/^[a-z][a-z0-9-]*$/.test(report.event ?? "")) return null;
  const known = Object.hasOwn(EVENTS, report.event) ? EVENTS[report.event] : {};
  return {
    ...report,
    details: details.join(", "),
    variables: report.variables?.replaceAll(",", ", "),
    what: known.what ?? `Something that syq didn't expect: ${report.event}`,
    question: known.question,
  };
}

// What to send of a report, given what people chose and wrote. They can leave
// out what may be private, but not change what syq says.
export function outgoing(report, { withMessage, setup, answer, comment, contact }) {
  const { event, place, details, version, command, stack } = report;
  const message = withMessage ? report.message : undefined;
  const { system, variables } = setup ? report : {};
  return {
    event, place, details, version, command, system, variables, message, stack,
    answer: answer ? `${report.question} ${answer}` : undefined,
    comment, contact,
  };
}

function start() {
  const find = (id) => document.getElementById(id);
  addEventListener("hashchange", () => location.reload());
  const report = parse(location.hash);
  if (!report) {
    find("no-report").hidden = false;
    return;
  }
  // Show each element whose data-show names something that the report has.
  for (const element of document.querySelectorAll("[data-show]")) {
    element.hidden = !report[element.dataset.show];
  }
  for (const element of document.querySelectorAll("[data-text]")) {
    element.textContent = report[element.dataset.text] ?? "";
  }
  find("setup-line").hidden = !report.system && !report.variables;
  const form = find("report");
  form.hidden = false;

  form.addEventListener("submit", async (submitted) => {
    submitted.preventDefault();
    const sent = outgoing(report, {
      withMessage: find("with-message").checked,
      setup: find("setup").checked,
      answer: form.elements.answer.value,
      comment: find("comment").value,
      contact: find("contact").value,
    });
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
