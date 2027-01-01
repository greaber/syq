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
const CHANGING = "Was anything writing to or deleting from the bucket at the time?";
const EVENTS = {
  "check-failed": { what: "syq found a mistake of its own, and went on" },
  "copy-stuck": { what: "A copy had files left that nothing worked on any more" },
  crash: { what: "syq crashed" },
  "s3-accepted-early": { what: "An S3 service said that it had stored an upload before syq had sent all of it" },
  "s3-listing-fit": { what: "The parts of an S3 listing did not fit together", question: CHANGING },
  "s3-listing-missed": { what: "An S3 listing left out an object that is there", question: CHANGING },
  "s3-listing-order": { what: "An S3 service listed names in another order than syq relies on", question: CHANGING },
  "s3-other-contents": { what: "An S3 service confirmed an upload with the checksum of other contents" },
  "s3-wrong-range": { what: "An S3 service sent another part of an object than syq had asked for" },
};

const OWN = {
  event: ["event", /^[a-z][a-z0-9-]{0,39}$/],
  at: ["place", /^[\w./@+:-]{0,200}$/],
  syq: ["version", /^[\w.+-]{0,100}$/],
  sys: ["system", /^[\w.-]*$/],
  run: ["command", /^[\w.,:=@+/ -]*$/],
  env: ["variables", /^[\w,.]*$/],
  stack: ["stack", /^[\w-]*$/],
  said: ["message", /^/],
};
const DETAIL = [/^[a-z][a-z0-9-]*$/, /^[\w.,:-]*$/];

// What a link says, or null if syq did not print it like this. The command and
// the message can hold words, so these are all that somebody else's link could
// make this page say.
export function parse(hash) {
  if (hash.length > 4000) return null;
  const report = {};
  const details = [];
  for (const [name, value] of new URLSearchParams(hash.replace(/^#/, ""))) {
    if (Object.hasOwn(OWN, name)) {
      const [field, allowed] = OWN[name];
      if (!allowed.test(value)) return null;
      report[field] = value;
    } else if (DETAIL[0].test(name) && DETAIL[1].test(value)) {
      details.push(`${name} ${value}`);
    } else {
      return null;
    }
  }
  if (!report.event) return null;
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
    answer: report.question && answer ? `${report.question} ${answer}` : undefined,
    comment, contact,
  };
}

const PROBLEMS = {
  400: "Our side didn't accept this report. Please tell us about it on GitHub instead, where it will be public.",
  429: "Too many reports came from your network. Please try again in a minute.",
  503: "We can't take more reports today. Please try again tomorrow.",
};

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

  // Enter in a field would submit the form, but only the button sends.
  form.addEventListener("submit", (event) => event.preventDefault());
  const button = form.querySelector("button");
  button.addEventListener("click", async () => {
    const sent = outgoing(report, {
      withMessage: find("with-message").checked,
      setup: find("setup").checked,
      answer: form.elements.answer.value,
      comment: find("comment").value,
      contact: find("contact").value,
    });
    button.disabled = true;
    find("failed").hidden = true;
    let problem = "We couldn't be reached, or our answer got lost. Please try again in a minute.";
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
      problem = PROBLEMS[response.status] ?? "Something went wrong on our side. Please try again in a minute.";
    } catch {
      // The browser got no answer.
    }
    find("failed").textContent = problem;
    find("failed").hidden = false;
    button.disabled = false;
  });
}

if (typeof document !== "undefined") start();
