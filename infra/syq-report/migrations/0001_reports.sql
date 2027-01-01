-- One row per report that somebody sent. What a report does not have is NULL.
CREATE TABLE reports (
  id        INTEGER PRIMARY KEY,
  day       TEXT    NOT NULL,  -- YYYY-MM-DD, UTC
  event     TEXT    NOT NULL,  -- s3-listing-order, or crash
  place     TEXT,              -- the line of syq's code: src/transfer.rs:12
  details   TEXT,              -- service google, page 17
  version   TEXT,
  command   TEXT,              -- cp _ --as s3, where _ is something left out
  system    TEXT,              -- linux-x86_64
  variables TEXT,              -- names of environment variables that were set
  message   TEXT,              -- a crash's error text, unless the sender left it out
  stack     TEXT,              -- a crash's call stack
  answer    TEXT,              -- the event's question and the answer to it
  comment   TEXT,
  contact   TEXT,
  mailed    INTEGER NOT NULL   -- 1 when an email about it was sent
);
CREATE INDEX reports_day ON reports(day);
CREATE INDEX reports_event ON reports(event, version, place);

CREATE VIEW report_counts AS
  SELECT event, version, place, COUNT(*) AS reports, COUNT(comment) AS comments,
         MIN(day) AS first_day, MAX(day) AS last_day
  FROM reports
  GROUP BY event, version, place;
