-- One row per report that somebody sent. What a report does not have is NULL.
CREATE TABLE reports (
  id      INTEGER PRIMARY KEY,
  day     TEXT    NOT NULL,  -- YYYY-MM-DD, UTC
  event   TEXT    NOT NULL,  -- s3-listing-order, or panic src/transfer.rs:12
  details TEXT,              -- service google, page 17
  version TEXT,
  command TEXT,
  system  TEXT,
  answer  TEXT,              -- the event's question and the answer to it
  comment TEXT,
  contact TEXT,
  mailed  INTEGER NOT NULL   -- 1 when an email about it was due
);
CREATE INDEX reports_day ON reports(day);
CREATE INDEX reports_event ON reports(event, version);

CREATE VIEW report_counts AS
  SELECT event, version, COUNT(*) AS reports, COUNT(comment) AS comments,
         MIN(day) AS first_day, MAX(day) AS last_day
  FROM reports
  GROUP BY event, version;
