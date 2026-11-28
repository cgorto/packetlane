//! The store's schema and every statement run against it, as text plus
//! parameters. Nothing here touches a database; `shell::store` executes what
//! these functions describe.

use serde::Serialize;
use serde::ser::Serializer;

/// Layout 8: segments of format version 6, whose sections do not depend on
/// the ids the store gives lanes until the segment is finished; a store of
/// an earlier layout is refused.
pub const SCHEMA_VERSION: i64 = 8;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY,
  root TEXT NOT NULL UNIQUE,
  config TEXT NOT NULL DEFAULT '',
  ingested_ns INTEGER NOT NULL DEFAULT 0
);
-- Runs whose end-of-ingest step (lane totals, the comparison of sources)
-- is owed: a file of theirs changed and that step has not committed since.
CREATE TABLE IF NOT EXISTS unfinished (
  run_id INTEGER PRIMARY KEY REFERENCES runs(id)
);
CREATE TABLE IF NOT EXISTS files (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL REFERENCES runs(id),
  path TEXT NOT NULL,
  rel TEXT NOT NULL,
  source TEXT NOT NULL,
  format TEXT NOT NULL,
  size INTEGER NOT NULL,
  checksum INTEGER NOT NULL,
  packets INTEGER NOT NULL DEFAULT 0,
  entries INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  first_packet INTEGER,
  last_packet INTEGER,
  UNIQUE (run_id, rel)
);
CREATE TABLE IF NOT EXISTS lanes (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL REFERENCES runs(id),
  source TEXT NOT NULL,
  kind TEXT NOT NULL,
  apid INTEGER NOT NULL DEFAULT -1,
  ptype INTEGER NOT NULL DEFAULT -1,
  file_id INTEGER NOT NULL DEFAULT 0,
  count INTEGER NOT NULL DEFAULT 0,
  receive_min INTEGER,
  receive_max INTEGER,
  receive_count INTEGER NOT NULL DEFAULT 0,
  packet_min INTEGER,
  packet_max INTEGER,
  packet_count INTEGER NOT NULL DEFAULT 0,
  order_min INTEGER,
  order_max INTEGER,
  UNIQUE (run_id, source, kind, apid, ptype, file_id)
);
-- The tables `packets` and `field_values` are not in the file: they are
-- served from the segment files, on every connection the store opens (see
-- shell::vtab).
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY,
  file_id INTEGER NOT NULL REFERENCES files(id),
  lane_id INTEGER NOT NULL REFERENCES lanes(id),
  offset INTEGER NOT NULL,
  log_ns INTEGER,
  text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS logs_time ON logs (log_ns, lane_id);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL REFERENCES runs(id),
  file_id INTEGER,
  lane_id INTEGER,
  packet_id INTEGER,
  severity TEXT NOT NULL,
  kind TEXT NOT NULL,
  message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS coarse (
  lane_id INTEGER NOT NULL,
  clock INTEGER NOT NULL,
  bucket INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (lane_id, clock, bucket)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS coarse_meta (
  run_id INTEGER NOT NULL,
  clock INTEGER NOT NULL,
  origin INTEGER NOT NULL,
  width INTEGER NOT NULL,
  PRIMARY KEY (run_id, clock)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS file_series (
  file_id INTEGER NOT NULL REFERENCES files(id),
  lane_id INTEGER NOT NULL REFERENCES lanes(id),
  packet TEXT NOT NULL,
  field TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (file_id, lane_id, packet, field)
) WITHOUT ROWID;
-- One row per segment file of packets; see pure::segment.
CREATE TABLE IF NOT EXISTS segments (
  file_id INTEGER PRIMARY KEY REFERENCES files(id),
  name TEXT NOT NULL UNIQUE,
  first_packet INTEGER NOT NULL,
  last_packet INTEGER NOT NULL,
  receive_min INTEGER,
  receive_max INTEGER,
  receive_shift INTEGER,
  packet_min INTEGER,
  packet_max INTEGER,
  packet_shift INTEGER,
  order_shift INTEGER NOT NULL
);
-- What each segment holds of each lane; a packet lane's count and time
-- ranges in `lanes` are worked out from these rows.
CREATE TABLE IF NOT EXISTS segment_lanes (
  file_id INTEGER NOT NULL REFERENCES files(id),
  lane_id INTEGER NOT NULL REFERENCES lanes(id),
  count INTEGER NOT NULL,
  receive_min INTEGER,
  receive_max INTEGER,
  receive_count INTEGER NOT NULL,
  packet_min INTEGER,
  packet_max INTEGER,
  packet_count INTEGER NOT NULL,
  order_min INTEGER NOT NULL,
  order_max INTEGER NOT NULL,
  PRIMARY KEY (lane_id, file_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS segment_lanes_file ON segment_lanes (file_id);
-- Hands out the serial in each segment's name; AUTOINCREMENT never hands
-- out a committed one again, so no name a reader listed is ever reused.
CREATE TABLE IF NOT EXISTS segment_serial (id INTEGER PRIMARY KEY AUTOINCREMENT);
DROP VIEW IF EXISTS log_view;
CREATE VIEW log_view AS
  SELECT g.id, r.root AS run, l.source, f.rel AS file,
         strftime('%Y-%m-%dT%H:%M:%f', g.log_ns / 1000000000.0, 'unixepoch') AS log_time,
         g.text, g.offset, g.log_ns
  FROM logs g
  JOIN files f ON f.id = g.file_id
  JOIN lanes l ON l.id = g.lane_id
  JOIN runs r ON r.id = f.run_id;
DROP VIEW IF EXISTS finding_view;
CREATE VIEW finding_view AS
  SELECT x.id, r.root AS run, x.severity, x.kind, l.source, NULLIF(l.apid, -1) AS apid,
         f.rel AS file, x.message
  FROM findings x
  JOIN runs r ON r.id = x.run_id
  LEFT JOIN lanes l ON l.id = x.lane_id
  LEFT JOIN files f ON f.id = x.file_id;
DROP VIEW IF EXISTS file_view;
CREATE VIEW file_view AS
  SELECT f.id, r.root AS run, f.source, f.rel AS file, f.format, f.size, f.packets,
         f.entries, f.note
  FROM files f
  JOIN runs r ON r.id = f.run_id;
";

/// The two views over `packets` and `field_values`, each a statement of its
/// own: a store opened only for reading, last written by a build whose
/// views were other than these, shadows them with temporary views made from
/// these statements (see `shell::store`). Each reads one table, with the
/// run, file, source and packet columns the tables carry beside their own
/// (see `shell::vtab`), so the constraints a query puts on them, and the
/// order it asks for, reach the table and nothing is joined that SQLite
/// could put first: the rows are those of the views that joined `runs`,
/// `files`, `lanes` and `packets`.
pub const VIEWS: [(&str, &str); 2] = [("value_view", VALUE_VIEW), ("packet_view", PACKET_VIEW)];

pub const VALUE_VIEW: &str = "CREATE VIEW value_view AS
  SELECT v.packet_id AS id, v.pl_run AS run, v.pl_source AS source, v.pl_file AS file,
         v.pl_apid AS apid, v.packet, v.field, v.num AS value, v.text,
         strftime('%Y-%m-%dT%H:%M:%f', v.pl_receive_ns / 1000000000.0, 'unixepoch') AS receive_time,
         strftime('%Y-%m-%dT%H:%M:%f', v.pl_packet_ns / 1000000000.0, 'unixepoch') AS packet_time,
         v.pl_idx AS idx, v.pl_receive_ns AS receive_ns, v.pl_packet_ns AS packet_ns
  FROM field_values v";

pub const PACKET_VIEW: &str = "CREATE VIEW packet_view AS
  SELECT p.id, p.pl_run AS run, p.pl_source AS source, p.pl_file AS file, p.apid,
         CASE p.ptype WHEN 0 THEN 'tm' WHEN 1 THEN 'tc' END AS type,
         p.seq, p.length,
         strftime('%Y-%m-%dT%H:%M:%f', p.receive_ns / 1000000000.0, 'unixepoch') AS receive_time,
         strftime('%Y-%m-%dT%H:%M:%f', p.packet_ns / 1000000000.0, 'unixepoch') AS packet_time,
         p.label, p.idx, p.offset, p.ptype, p.receive_ns, p.packet_ns
  FROM packets p";

#[derive(Debug, Clone, PartialEq)]
pub enum Param {
    Null,
    Int(i64),
    Text(String),
}

impl From<i64> for Param {
    fn from(v: i64) -> Self {
        Param::Int(v)
    }
}

impl From<&str> for Param {
    fn from(v: &str) -> Self {
        Param::Text(v.to_string())
    }
}

impl From<String> for Param {
    fn from(v: String) -> Self {
        Param::Text(v)
    }
}

impl From<Option<i64>> for Param {
    fn from(v: Option<i64>) -> Self {
        v.map_or(Param::Null, Param::Int)
    }
}

/// One statement and the values for its `?` placeholders, in order.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub sql: String,
    pub params: Vec<Param>,
}

impl Query {
    pub fn new(sql: impl Into<String>, params: Vec<Param>) -> Self {
        Self {
            sql: sql.into(),
            params,
        }
    }
}

/// One value read back from the store.
#[derive(Debug, Clone, PartialEq)]
pub enum Cell {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

/// The largest integer a browser's number type holds exactly.
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

impl Serialize for Cell {
    /// Integers too large for a browser to hold exactly (nanosecond
    /// timestamps are) are written as strings so no digits are lost.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Cell::Null => s.serialize_unit(),
            Cell::Int(v) if (-MAX_SAFE_INT..=MAX_SAFE_INT).contains(v) => s.serialize_i64(*v),
            Cell::Int(v) => s.serialize_str(&v.to_string()),
            Cell::Real(v) if v.is_finite() => s.serialize_f64(*v),
            Cell::Real(v) => s.serialize_str(&v.to_string()),
            Cell::Text(v) => s.serialize_str(v),
        }
    }
}

impl Cell {
    pub fn int(&self) -> Option<i64> {
        match self {
            Cell::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Cell::Text(v) => Some(v),
            _ => None,
        }
    }
}

/// The rows a query returned.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Cell>>,
    /// True if there were more rows than the limit the caller set.
    pub truncated: bool,
}

/// Which clock the timeline's horizontal axis shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    /// When each logging host received the packet; log time for text logs.
    Receive,
    /// The packet's own timestamp; log time for text logs.
    Packet,
    /// Order of ingest, for packets with no usable time. No text logs.
    Order,
}

impl Clock {
    pub fn parse(s: &str) -> Option<Clock> {
        match s {
            "receive" => Some(Clock::Receive),
            "packet" => Some(Clock::Packet),
            "order" => Some(Clock::Order),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Clock::Receive => "receive",
            Clock::Packet => "packet",
            Clock::Order => "order",
        }
    }

    /// The `packets` column this clock reads.
    pub fn packet_column(self) -> &'static str {
        match self {
            Clock::Receive => "receive_ns",
            Clock::Packet => "packet_ns",
            Clock::Order => "id",
        }
    }

    /// The `logs` column this clock reads, if text logs have a place on it.
    pub fn log_column(self) -> Option<&'static str> {
        match self {
            Clock::Receive | Clock::Packet => Some("log_ns"),
            Clock::Order => None,
        }
    }
}

const RUN_LANES: &str = "(SELECT id FROM lanes WHERE run_id = ?)";

// ---- reading ---------------------------------------------------------------

pub fn runs() -> Query {
    Query::new(
        "SELECT r.id, r.root, r.ingested_ns,
                (SELECT COUNT(*) FROM files f WHERE f.run_id = r.id),
                (SELECT COALESCE(SUM(f.packets), 0) FROM files f WHERE f.run_id = r.id),
                (SELECT COALESCE(SUM(f.entries), 0) FROM files f WHERE f.run_id = r.id),
                (SELECT COUNT(*) FROM findings x WHERE x.run_id = r.id AND x.severity = 'problem')
         FROM runs r ORDER BY r.ingested_ns DESC, r.id DESC",
        vec![],
    )
}

pub fn run_row(run: i64) -> Query {
    Query::new(
        "SELECT id, root, config, ingested_ns FROM runs WHERE id = ?",
        vec![run.into()],
    )
}

pub fn run_lanes(run: i64) -> Query {
    Query::new(
        "SELECT l.id, l.source, l.kind, l.apid, l.ptype, l.file_id, l.count,
                l.receive_min, l.receive_max, l.receive_count,
                l.packet_min, l.packet_max, l.packet_count,
                l.order_min, l.order_max,
                COALESCE((SELECT f.rel FROM files f WHERE f.id = l.file_id), '')
         FROM lanes l WHERE l.run_id = ?
         ORDER BY l.source, l.kind = 'log', l.kind = 'other', l.ptype, l.apid, l.id",
        vec![run.into()],
    )
}

pub fn run_files(run: i64) -> Query {
    Query::new(
        "SELECT id, rel, source, format, size, packets, entries, note
         FROM files WHERE run_id = ? ORDER BY rel",
        vec![run.into()],
    )
}

/// What a run's findings are ordered by, without their packets' times,
/// which come from the segment files: id, whether it is only information,
/// packet id. See [`run_findings`] for the order.
pub fn run_finding_keys(run: i64) -> Query {
    Query::new(
        "SELECT id, severity = 'info', packet_id FROM findings WHERE run_id = ?",
        vec![run.into()],
    )
}

/// Some of a run's findings, by id (a JSON array of them), without their
/// packets' times. Columns: id, severity, kind, message, lane, file,
/// packet, file's rel.
pub fn findings_by_id(run: i64, ids_json: &str) -> Query {
    Query::new(
        "SELECT x.id, x.severity, x.kind, x.message, x.lane_id, x.file_id, x.packet_id,
                COALESCE((SELECT f.rel FROM files f WHERE f.id = x.file_id), '')
         FROM findings x
         WHERE x.run_id = ? AND x.id IN (SELECT value FROM json_each(?))",
        vec![run.into(), ids_json.into()],
    )
}

/// The segments of a run, in id order. Columns: name, first packet id,
/// last packet id.
pub fn run_segment_ranges(run: i64) -> Query {
    Query::new(
        "SELECT name, first_packet, last_packet FROM segments
         WHERE file_id IN (SELECT id FROM files WHERE run_id = ?)
         ORDER BY first_packet",
        vec![run.into()],
    )
}

/// Bucket width that divides `from..=to` into at most `buckets` buckets.
pub fn bucket_width(from: i64, to: i64, buckets: i64) -> i64 {
    let span = to.saturating_sub(from).saturating_add(1).max(1);
    let buckets = buckets.max(1);
    (span / buckets + i64::from(span % buckets != 0)).max(1)
}

/// Text log entry counts per lane and bucket, or `None` on a clock with no
/// place for text logs.
pub fn log_density(run: i64, clock: Clock, from: i64, to: i64, buckets: i64) -> Option<Query> {
    let c = clock.log_column()?;
    Some(Query::new(
        format!(
            "SELECT lane_id, ({c} - ?) / ? AS b, COUNT(*) FROM logs
             WHERE {c} BETWEEN ? AND ? AND lane_id IN {RUN_LANES}
             GROUP BY lane_id, b"
        ),
        vec![
            from.into(),
            bucket_width(from, to, buckets).into(),
            from.into(),
            to.into(),
            run.into(),
        ],
    ))
}

/// What a run has to plot from kept fields: every lane, packet name and
/// field with numbers stored. Columns: lane, packet, field, count.
///
/// Read from the counts kept per file at ingest (`file_series`), so that
/// opening a run does not read every stored value.
pub fn run_series(run: i64) -> Query {
    Query::new(
        "SELECT lane_id, packet, field, SUM(count)
         FROM file_series
         WHERE file_id IN (SELECT id FROM files WHERE run_id = ?)
         GROUP BY lane_id, packet, field
         ORDER BY lane_id, packet, field",
        vec![run.into()],
    )
}

/// Individual log entries in a window. Columns: id, lane, time, text.
pub fn log_items(run: i64, clock: Clock, from: i64, to: i64, limit: i64) -> Option<Query> {
    let c = clock.log_column()?;
    Some(Query::new(
        format!(
            "SELECT id, lane_id, {c}, substr(text, 1, 240) FROM logs
             WHERE {c} BETWEEN ? AND ? AND lane_id IN {RUN_LANES}
             ORDER BY {c} LIMIT ?"
        ),
        vec![from.into(), to.into(), run.into(), limit.into()],
    ))
}

pub fn log_detail(id: i64) -> Query {
    Query::new(
        "SELECT g.id, g.offset, g.log_ns, g.text, g.lane_id, f.rel, l.source, f.run_id
         FROM logs g JOIN files f ON f.id = g.file_id JOIN lanes l ON l.id = g.lane_id
         WHERE g.id = ?",
        vec![id.into()],
    )
}

/// Text log entries containing `needle`, ignoring ASCII case.
/// Columns: id, lane, time, text.
pub fn search_logs(run: i64, needle: &str, limit: i64) -> Query {
    Query::new(
        format!(
            "SELECT id, lane_id, log_ns, substr(text, 1, 240) FROM logs
             WHERE lane_id IN {RUN_LANES} AND instr(lower(text), lower(?)) > 0
             ORDER BY log_ns LIMIT ?"
        ),
        vec![run.into(), needle.into(), limit.into()],
    )
}

pub fn run_config(run: i64) -> Query {
    Query::new("SELECT config FROM runs WHERE id = ?", vec![run.into()])
}

/// Paths already ingested under a folder, for the file browser.
/// Columns: path, packets, entries, note.
pub fn files_under(prefix: &str) -> Query {
    Query::new(
        "SELECT path, packets, entries, note FROM files
         WHERE substr(path, 1, length(?)) = ?",
        vec![prefix.into(), prefix.into()],
    )
}

// ---- writing ---------------------------------------------------------------

/// The id and stored configuration text of the run for a folder.
pub const RUN_BY_ROOT: &str = "SELECT id, config FROM runs WHERE root = ?";
/// Files a run holds. Columns: path, rel.
pub const RUN_FILE_PATHS: &str = "SELECT path, rel FROM files WHERE run_id = ? ORDER BY rel";
/// The files of a run. Columns: id.
pub const RUN_FILE_IDS: &str = "SELECT id FROM files WHERE run_id = ?";

/// Statements that empty a run, each taking the run id. Used when its
/// configuration changes, because names, clocks and time formats are
/// applied as files are read. The run's segment files are removed after
/// the transaction commits.
pub const RESET_RUN: [&str; 9] = [
    "DELETE FROM segments WHERE file_id IN (SELECT id FROM files WHERE run_id = ?)",
    "DELETE FROM segment_lanes WHERE file_id IN (SELECT id FROM files WHERE run_id = ?)",
    "DELETE FROM file_series WHERE file_id IN (SELECT id FROM files WHERE run_id = ?)",
    "DELETE FROM logs WHERE file_id IN (SELECT id FROM files WHERE run_id = ?)",
    "DELETE FROM findings WHERE run_id = ?",
    "DELETE FROM coarse WHERE lane_id IN (SELECT id FROM lanes WHERE run_id = ?)",
    "DELETE FROM coarse_meta WHERE run_id = ?",
    "DELETE FROM lanes WHERE run_id = ?",
    "DELETE FROM files WHERE run_id = ?",
];
pub const UPSERT_RUN: &str = "INSERT INTO runs (root, config, ingested_ns) VALUES (?, ?, ?)
     ON CONFLICT (root) DO UPDATE SET config = excluded.config, ingested_ns = excluded.ingested_ns";
pub const RUN_ID: &str = "SELECT id FROM runs WHERE root = ?";
/// A file of a run by its path within the run. Columns: id, size, checksum.
pub const FILE_BY_REL: &str = "SELECT id, size, checksum FROM files WHERE run_id = ? AND rel = ?";
/// Statements that remove one file and what was read from it, each taking
/// the file id. Its segment file is removed after the transaction commits.
pub const DELETE_FILE: [&str; 7] = [
    "DELETE FROM segments WHERE file_id = ?",
    "DELETE FROM segment_lanes WHERE file_id = ?",
    "DELETE FROM file_series WHERE file_id = ?",
    "DELETE FROM logs WHERE file_id = ?",
    "DELETE FROM findings WHERE file_id = ?",
    "DELETE FROM lanes WHERE kind = 'log' AND file_id = ?",
    "DELETE FROM files WHERE id = ?",
];
pub const INSERT_FILE: &str =
    "INSERT INTO files (run_id, path, rel, source, format, size, checksum)
     VALUES (?, ?, ?, ?, ?, ?, ?)";
/// Takes packets, entries, note, first packet id, last packet id, file id.
pub const FINISH_FILE: &str = "UPDATE files
     SET packets = ?, entries = ?, note = ?, first_packet = ?, last_packet = ?
     WHERE id = ?";
pub const INSERT_LANE: &str =
    "INSERT OR IGNORE INTO lanes (run_id, source, kind, apid, ptype, file_id)
     VALUES (?, ?, ?, ?, ?, ?)";
pub const LANE_ID: &str = "SELECT id FROM lanes
     WHERE run_id = ? AND source = ? AND kind = ? AND apid = ? AND ptype = ? AND file_id = ?";
/// The id the next file's first packet gets: one more than the highest any
/// segment holds. A file's packets are numbered from there with no gaps.
pub const NEXT_PACKET_ID: &str = "SELECT COALESCE(MAX(last_packet), 0) + 1 FROM segments";
pub const INSERT_LOG: &str =
    "INSERT INTO logs (file_id, lane_id, offset, log_ns, text) VALUES (?, ?, ?, ?, ?)";
/// How many numbers one file holds of one kept field of one lane.
pub const INSERT_FILE_SERIES: &str =
    "INSERT INTO file_series (file_id, lane_id, packet, field, count) VALUES (?, ?, ?, ?, ?)";
pub const INSERT_FINDING: &str = "INSERT INTO findings
     (run_id, file_id, lane_id, packet_id, severity, kind, message) VALUES (?, ?, ?, ?, ?, ?, ?)";
pub const DELETE_CROSS_FINDINGS: &str = "DELETE FROM findings WHERE run_id = ? AND file_id IS NULL";
/// Records that a run's end-of-ingest step is owed; in the transaction
/// that changes one of its files. Takes the run id.
pub const MARK_UNFINISHED: &str = "INSERT OR IGNORE INTO unfinished (run_id) VALUES (?)";
/// Whether a run's end-of-ingest step is owed. Takes the run id; one row if
/// so.
pub const IS_UNFINISHED: &str = "SELECT 1 FROM unfinished WHERE run_id = ?";
/// Clears the debt; in the transaction of the end-of-ingest step. Takes the
/// run id.
pub const CLEAR_UNFINISHED: &str = "DELETE FROM unfinished WHERE run_id = ?";

// ---- segments ------------------------------------------------------------------
//
// Each packet file's packets are also written to a segment file beside the
// store (see `pure::segment`); the `segments` table lists them.

/// Takes file id, name, first and last packet id, receive min, max and
/// shift, packet min, max and shift, order shift.
pub const INSERT_SEGMENT: &str = "INSERT INTO segments
     (file_id, name, first_packet, last_packet, receive_min, receive_max, receive_shift,
      packet_min, packet_max, packet_shift, order_shift)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
/// Takes a new serial for a segment's name: the row's id, read with
/// `last_insert_rowid`, then [`DROP_SEGMENT_SERIAL`].
pub const NEXT_SEGMENT_SERIAL: &str = "INSERT INTO segment_serial DEFAULT VALUES";
pub const DROP_SEGMENT_SERIAL: &str = "DELETE FROM segment_serial";

// What files read in parallel are foreseen to get: the ids SQLite hands
// out are one more than the highest in use (the serial one more than the
// highest ever), so these are read once, and what each file stored does
// to them is followed (see `shell::store`). Each file's own statements
// then check the ids it was given.

/// The files of a run by path within it. Columns: rel, id, size, checksum.
pub const RUN_FILE_IDENTITIES: &str = "SELECT rel, id, size, checksum FROM files WHERE run_id = ?";
/// Every file's id. Columns: id.
pub const ALL_FILE_IDS: &str = "SELECT id FROM files";
/// Every lane. Columns: id, run id, source, kind, apid, ptype, file id.
pub const ALL_LANES: &str = "SELECT id, run_id, source, kind, apid, ptype, file_id FROM lanes";
/// Every segment's file and last packet id. Columns: file id, last packet.
pub const ALL_SEGMENT_ENDS: &str = "SELECT file_id, last_packet FROM segments";
/// The last serial handed out, if any. Columns: serial.
pub const LAST_SEGMENT_SERIAL: &str =
    "SELECT seq FROM sqlite_sequence WHERE name = 'segment_serial'";
/// The segment of one file, if it has one. Columns: name.
pub const FILE_SEGMENT: &str = "SELECT name FROM segments WHERE file_id = ?";
/// The segments of a run's files. Columns: name.
pub const RUN_SEGMENTS: &str =
    "SELECT name FROM segments WHERE file_id IN (SELECT id FROM files WHERE run_id = ?)";
/// Every segment the store lists. Columns: name.
pub const ALL_SEGMENTS: &str = "SELECT name FROM segments";

/// The segments a statement over `packets` or `field_values` reads, in id
/// order. Columns: file id, name, first and last packet id, lowest and
/// highest receive time, lowest and highest packet time, the file's run
/// and its path within the run.
pub const MANIFEST_SEGMENTS: &str = "SELECT s.file_id, s.name, s.first_packet, s.last_packet,
            s.receive_min, s.receive_max, s.packet_min, s.packet_max, f.run_id, f.rel
     FROM segments s JOIN files f ON f.id = s.file_id ORDER BY s.first_packet";
/// What each segment holds of each lane, and the lane's source, APID and
/// type (-1 for none). Columns: file id, lane id, how many packets, how
/// many have a receive time, how many a packet time, source, APID, type.
pub const MANIFEST_LANES: &str = "SELECT s.file_id, s.lane_id, s.count, s.receive_count,
            s.packet_count, l.source, l.apid, l.ptype
     FROM segment_lanes s JOIN lanes l ON l.id = s.lane_id";
/// Every run's folder. Columns: id, root.
pub const MANIFEST_RUNS: &str = "SELECT id, root FROM runs";
/// How many numbers are kept, about, for the planner. Columns: count.
pub const MANIFEST_VALUES: &str = "SELECT COALESCE(SUM(count), 0) FROM file_series";

/// The segments of a run holding packets whose time on `clock` may lie in
/// `from..=to`, in id order. Columns: name, first packet id, lowest and
/// highest value on the clock.
pub fn segments_in_window(run: i64, clock: Clock, from: i64, to: i64) -> Query {
    let (min, max) = match clock {
        Clock::Receive => ("receive_min", "receive_max"),
        Clock::Packet => ("packet_min", "packet_max"),
        Clock::Order => ("first_packet", "last_packet"),
    };
    Query::new(
        format!(
            "SELECT name, first_packet, {min}, {max} FROM segments
             WHERE file_id IN (SELECT id FROM files WHERE run_id = ?)
               AND {min} <= ? AND {max} >= ?
             ORDER BY first_packet"
        ),
        vec![run.into(), to.into(), from.into()],
    )
}

/// The segment holding a packet, and its file. Columns: name, first packet
/// id, path, rel, run id, format.
pub fn packet_segment(id: i64) -> Query {
    Query::new(
        "SELECT s.name, s.first_packet, f.path, f.rel, f.run_id, f.format
         FROM segments s JOIN files f ON f.id = s.file_id
         WHERE ?1 BETWEEN s.first_packet AND s.last_packet",
        vec![id.into()],
    )
}

/// A lane's source. Columns: source.
pub fn lane_source(lane: i64) -> Query {
    Query::new("SELECT source FROM lanes WHERE id = ?", vec![lane.into()])
}

/// Takes file id, lane id, count, receive min, max and count, packet min,
/// max and count, first and last packet id: what one segment holds of one
/// lane.
pub const INSERT_SEGMENT_LANE: &str = "INSERT INTO segment_lanes
     (file_id, lane_id, count, receive_min, receive_max, receive_count,
      packet_min, packet_max, packet_count, order_min, order_max)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

/// Sets each packet lane's count and time ranges for a run from what its
/// segments hold of it (`segment_lanes`), which is kept as each file is
/// read and removed with the file. A lane none of whose packets are left
/// reads as empty. No packet is read.
pub const LANES_FROM_SEGMENTS: &str = "UPDATE lanes SET
       (count, receive_min, receive_max, receive_count,
        packet_min, packet_max, packet_count, order_min, order_max) =
       (SELECT COALESCE(SUM(count), 0), MIN(receive_min), MAX(receive_max),
               COALESCE(SUM(receive_count), 0), MIN(packet_min), MAX(packet_max),
               COALESCE(SUM(packet_count), 0), MIN(order_min), MAX(order_max)
        FROM segment_lanes WHERE lane_id = lanes.id)
     WHERE run_id = ? AND kind != 'log'";
pub const REFRESH_LOG_LANES: &str = "UPDATE lanes SET
       (count, receive_min, receive_max, receive_count, packet_min, packet_max, packet_count) =
       (SELECT COUNT(*), MIN(log_ns), MAX(log_ns), COUNT(log_ns),
               MIN(log_ns), MAX(log_ns), COUNT(log_ns)
        FROM logs WHERE lane_id = lanes.id)
     WHERE run_id = ? AND kind = 'log'";

// ---- cross-source checks ---------------------------------------------------

/// Pairs of packet lanes in a run that carry the same stream from different
/// sources. Columns: lane a, source a, lane b, source b, apid, ptype.
pub fn lane_pairs(run: i64) -> Query {
    Query::new(
        "SELECT a.id, a.source, b.id, b.source, a.apid, a.ptype
         FROM lanes a JOIN lanes b
           ON b.run_id = a.run_id AND b.kind = 'packet' AND b.apid = a.apid
          AND b.ptype = a.ptype AND b.source != a.source
         WHERE a.run_id = ? AND a.kind = 'packet'
         ORDER BY a.apid, a.ptype, a.source, b.source",
        vec![run.into()],
    )
}

// Whether a packet of one lane is also in another is asked by the checksum
// of its bytes, from the checksum sections of the run's segment files: see
// `pure::cross` and `shell::cross`.

/// Streams with a per-file finding of the given kind.
/// Columns: lane, source, apid, ptype, packet id of the finding.
pub fn lanes_with_finding(run: i64, kind: &str) -> Query {
    Query::new(
        "SELECT x.lane_id, l.source, l.apid, l.ptype, MIN(x.packet_id)
         FROM findings x JOIN lanes l ON l.id = x.lane_id
         WHERE x.run_id = ? AND x.kind = ? AND x.file_id IS NOT NULL
         GROUP BY x.lane_id",
        vec![run.into(), kind.into()],
    )
}

// ---- pre-counted density of text logs -------------------------------------------
//
// Packets are counted from their segment files (see `pure::segment`). Text
// log entries are counted from the `logs` table, and counting every entry
// of a long run for each redraw would be slow, so after an ingest the store
// keeps counts per log lane in `COARSE_BUCKETS` fixed buckets per clock. A
// view whose own buckets are at least that wide is drawn from those counts;
// a narrower view covers little enough to count directly. The buckets lie
// on a grid set by the whole run, packets included, on each clock.

/// Buckets kept per run and clock.
pub const COARSE_BUCKETS: i64 = 4096;

impl Clock {
    pub const ALL: [Clock; 3] = [Clock::Receive, Clock::Packet, Clock::Order];

    fn code(self) -> i64 {
        match self {
            Clock::Receive => 0,
            Clock::Packet => 1,
            Clock::Order => 2,
        }
    }
}

pub const CLEAR_COARSE: &str =
    "DELETE FROM coarse WHERE lane_id IN (SELECT id FROM lanes WHERE run_id = ?)";
pub const CLEAR_COARSE_META: &str = "DELETE FROM coarse_meta WHERE run_id = ?";

/// First and last value a run holds on each clock, read from its lanes.
/// One row: receive min, max; packet min, max; order min, max.
pub fn run_extents(run: i64) -> Query {
    Query::new(
        "SELECT MIN(receive_min), MAX(receive_max), MIN(packet_min), MAX(packet_max),
                MIN(order_min), MAX(order_max)
         FROM lanes WHERE run_id = ?",
        vec![run.into()],
    )
}

/// The statements that fill the pre-counted log buckets for one clock of a
/// run whose values on that clock span `min..=max`: the grid, and on a
/// clock with a place for text logs, their counts.
pub fn build_log_coarse(run: i64, clock: Clock, min: i64, max: i64) -> Vec<Query> {
    let width = bucket_width(min, max, COARSE_BUCKETS);
    let mut out = vec![Query::new(
        "INSERT INTO coarse_meta (run_id, clock, origin, width) VALUES (?, ?, ?, ?)",
        vec![run.into(), clock.code().into(), min.into(), width.into()],
    )];
    if let Some(column) = clock.log_column() {
        out.push(Query::new(
            format!(
                "INSERT INTO coarse (lane_id, clock, bucket, count)
                 SELECT lane_id, ?1, ({column} - ?2) / ?3 AS b, COUNT(*) FROM logs
                 WHERE {column} IS NOT NULL AND lane_id IN (SELECT id FROM lanes WHERE run_id = ?4)
                 GROUP BY lane_id, b"
            ),
            vec![clock.code().into(), min.into(), width.into(), run.into()],
        ));
    }
    out
}

/// Origin and bucket width of a run's pre-counted buckets on one clock.
pub fn coarse_meta(run: i64, clock: Clock) -> Query {
    Query::new(
        "SELECT origin, width FROM coarse_meta WHERE run_id = ? AND clock = ?",
        vec![run.into(), clock.code().into()],
    )
}

/// The pre-counted part of a window: the stored buckets that lie wholly
/// inside it, as (first bucket, last bucket, first value, last value).
fn whole_coarse_buckets(
    from: i64,
    to: i64,
    origin: i64,
    coarse_width: i64,
) -> Option<(i64, i64, i64, i64)> {
    let first = from
        .checked_sub(origin)?
        .checked_add(coarse_width - 1)?
        .div_euclid(coarse_width);
    let last = to
        .checked_sub(origin)?
        .checked_add(1)?
        .div_euclid(coarse_width)
        .checked_sub(1)?;
    if first > last {
        return None;
    }
    let lo = origin.checked_add(first.checked_mul(coarse_width)?)?;
    let hi = origin
        .checked_add(last.checked_add(1)?.checked_mul(coarse_width)?)?
        .checked_sub(1)?;
    Some((first, last, lo, hi))
}

/// The statements that count a window's text log entries into `buckets`
/// buckets. Each returns lane, bucket, count, and together they count every
/// entry in the window exactly once. `coarse` is the origin and width from
/// [`coarse_meta`], if the run has pre-counted buckets: those are used for
/// the part of the window they cover whole, and the two ends are counted
/// directly. None on a clock with no place for text logs.
pub fn log_density_stored(
    run: i64,
    clock: Clock,
    from: i64,
    to: i64,
    buckets: i64,
    coarse: Option<(i64, i64)>,
) -> Vec<Query> {
    let Some(column) = clock.log_column() else {
        return Vec::new();
    };
    let width = bucket_width(from, to, buckets);
    let direct = |lo: i64, hi: i64| {
        Query::new(
            format!(
                "SELECT lane_id, ({column} - ?) / ? AS b, COUNT(*) FROM logs
                 WHERE {column} BETWEEN ? AND ? AND lane_id IN {RUN_LANES}
                 GROUP BY lane_id, b"
            ),
            vec![from.into(), width.into(), lo.into(), hi.into(), run.into()],
        )
    };
    let whole = match coarse {
        Some((origin, coarse_width)) if coarse_width > 0 && width >= coarse_width => {
            whole_coarse_buckets(from, to, origin, coarse_width)
                .map(|found| (found, origin, coarse_width))
        }
        _ => None,
    };
    let Some(((first, last, lo, hi), origin, coarse_width)) = whole else {
        return vec![direct(from, to)];
    };
    let mut out = vec![Query::new(
        "SELECT lane_id, (?1 + bucket * ?2 - ?3) / ?4 AS b, SUM(count) FROM coarse
         WHERE clock = ?5 AND bucket BETWEEN ?6 AND ?7
           AND lane_id IN (SELECT id FROM lanes WHERE run_id = ?8 AND kind = 'log')
         GROUP BY lane_id, b",
        vec![
            origin.into(),
            coarse_width.into(),
            from.into(),
            width.into(),
            clock.code().into(),
            first.into(),
            last.into(),
            run.into(),
        ],
    )];
    if from < lo {
        out.push(direct(from, lo - 1));
    }
    if hi < to {
        out.push(direct(hi + 1, to));
    }
    out
}

/// Joins answers that each give bucket, min, max, count into one row a
/// bucket, in bucket order: the lowest min, the highest max, the counts
/// added.
pub fn merge_series(parts: &[&Table]) -> Table {
    let number = |c: &Cell| match c {
        Cell::Real(v) => Some(*v),
        Cell::Int(v) => Some(*v as f64),
        _ => None,
    };
    let mut merged: std::collections::BTreeMap<i64, (f64, f64, i64)> =
        std::collections::BTreeMap::new();
    for row in parts.iter().flat_map(|t| &t.rows) {
        let (Some(bucket), Some(lo), Some(hi), Some(count)) = (
            row.first().and_then(Cell::int),
            row.get(1).and_then(number),
            row.get(2).and_then(number),
            row.get(3).and_then(Cell::int),
        ) else {
            continue;
        };
        merged
            .entry(bucket)
            .and_modify(|m| *m = (m.0.min(lo), m.1.max(hi), m.2 + count))
            .or_insert((lo, hi, count));
    }
    Table {
        columns: ["bucket", "min", "max", "count"]
            .map(str::to_string)
            .to_vec(),
        rows: merged
            .into_iter()
            .map(|(b, (lo, hi, n))| {
                vec![Cell::Int(b), Cell::Real(lo), Cell::Real(hi), Cell::Int(n)]
            })
            .collect(),
        truncated: parts.iter().any(|t| t.truncated),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_width_covers_the_span() {
        assert_eq!(bucket_width(0, 99, 10), 10);
        assert_eq!(bucket_width(0, 100, 10), 11);
        assert_eq!(bucket_width(5, 5, 10), 1);
        assert_eq!(bucket_width(0, 9, 0), 10);
        assert_eq!(bucket_width(10, 0, 4), 1);
        assert_eq!(bucket_width(i64::MIN, i64::MAX, 1000), i64::MAX / 1000 + 1);
        // Every value in the span lands in a bucket below the count asked for.
        for (from, to, n) in [(0i64, 999, 7), (-50, 50, 3), (17, 1_000_003, 1920)] {
            let w = bucket_width(from, to, n);
            assert!((to - from) / w < n, "{from}..{to} in {n}");
        }
    }

    #[test]
    fn large_integers_are_serialised_as_strings() {
        let row = vec![
            Cell::Int(42),
            Cell::Int(1_767_225_600_000_000_000),
            Cell::Null,
            Cell::Real(1.5),
            Cell::Text("x".into()),
            Cell::Int(MAX_SAFE_INT),
            Cell::Int(-MAX_SAFE_INT - 1),
        ];
        assert_eq!(
            serde_json::to_string(&row).unwrap(),
            r#"[42,"1767225600000000000",null,1.5,"x",9007199254740991,"-9007199254740992"]"#
        );
    }

    #[test]
    fn clocks_map_to_columns() {
        assert_eq!(Clock::parse("receive"), Some(Clock::Receive));
        assert_eq!(Clock::parse("wall"), None);
        assert_eq!(Clock::Order.packet_column(), "id");
        assert!(log_density(1, Clock::Order, 0, 1, 10).is_none());
    }

    #[test]
    fn log_density_uses_pre_counted_buckets_only_when_they_are_fine_enough() {
        // Whole run: view buckets (250) are wider than the stored ones (100).
        let wide = log_density_stored(1, Clock::Receive, 1_000, 100_999, 400, Some((1_000, 100)));
        assert_eq!(wide.len(), 1);
        assert!(wide[0].sql.contains("FROM coarse") && wide[0].sql.contains("kind = 'log'"));
        assert_eq!(wide[0].params[5], Param::Int(0));
        assert_eq!(wide[0].params[6], Param::Int(999));
        // Zoomed in: view buckets (5) are narrower, so count the entries.
        let narrow = log_density_stored(1, Clock::Receive, 50_000, 51_999, 400, Some((1_000, 100)));
        assert_eq!(narrow.len(), 1);
        assert!(narrow[0].sql.contains("FROM logs"));
        // No stored buckets; and a clock with no text logs.
        assert_eq!(
            log_density_stored(1, Clock::Packet, 0, 99_999, 400, None).len(),
            1
        );
        assert!(log_density_stored(1, Clock::Order, 0, 99, 2, Some((1_000, 100))).is_empty());
        // A window that starts before the stored origin.
        let early = log_density_stored(1, Clock::Receive, -5_000, 100_999, 400, Some((1_000, 100)));
        assert_eq!(early[0].params[5], Param::Int(-60));
    }

    #[test]
    fn log_coarse_build_statements() {
        let q = build_log_coarse(7, Clock::Packet, 1_000, 410_599);
        assert_eq!(q.len(), 2);
        assert_eq!(
            q[0].params,
            vec![7.into(), 1.into(), 1_000.into(), 100.into()]
        );
        assert!(q[1].sql.contains("FROM logs") && q[1].sql.contains("log_ns"));
        // The order clock has a grid and no text logs.
        assert_eq!(build_log_coarse(7, Clock::Order, 1, 50).len(), 1);
    }

    #[test]
    fn pre_counted_buckets_are_only_used_where_they_fit_whole() {
        let coarse = Some((1_000, 100));
        // Neither stored bucket lies wholly inside 1050..=1149: count directly.
        let q = log_density_stored(1, Clock::Receive, 1_050, 1_149, 1, coarse);
        assert!(q.iter().all(|q| !q.sql.contains("FROM coarse")));
        // 1050..=1449 holds buckets 1..=3 whole (1100..=1399), plus two ends.
        let q = log_density_stored(1, Clock::Packet, 1_050, 1_449, 2, coarse);
        assert_eq!(q.len(), 3);
        assert_eq!(
            (&q[0].params[5], &q[0].params[6]),
            (&Param::Int(1), &Param::Int(3))
        );
        assert_eq!(
            (&q[1].params[2], &q[1].params[3]),
            (&Param::Int(1_050), &Param::Int(1_099))
        );
        assert_eq!(
            (&q[2].params[2], &q[2].params[3]),
            (&Param::Int(1_400), &Param::Int(1_449))
        );
        // Extremes fall back to counting directly instead of overflowing.
        let q = log_density_stored(1, Clock::Receive, i64::MIN, i64::MAX, 400, Some((0, 1)));
        assert!(!q.is_empty());
    }
}
