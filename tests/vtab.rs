//! The tables `packets` and `field_values`, which are served from the
//! segment files, against the oracle tables a store opened for tests also
//! writes (`pure::oracle`): the same SQL over either gives the same rows.
//! Also what the tables must refuse or stop: writes, a statement past its
//! time, a segment that is gone.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use packetlane::pure::sql::{Cell, Query, Table};
use packetlane::pure::synth::{Source, cosmos4_entry, cosmos4_header, demo_run, timed_packet};
use packetlane::shell::ingest::ingest_targets;
use packetlane::shell::store::Store;

/// A scratch folder that is removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "packetlane-vtab-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(fs::canonicalize(dir).unwrap())
    }

    fn db(&self) -> PathBuf {
        self.0.join("store.db")
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
    }

    fn ingest(&self, run: &str) {
        let run = fs::canonicalize(self.0.join(run)).unwrap();
        let mut store = Store::open_with_oracle(&self.db()).unwrap();
        ingest_targets(&mut store, &[run], None, None, None).unwrap();
    }

    fn reader(&self) -> Store {
        Store::open_read_only(&self.db(), Duration::from_secs(60)).unwrap()
    }

    fn root(&self, run: &str) -> String {
        self.0.join(run).to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Kept fields of every kind: numbers, text only, a number with a label
/// as text, arrays, floats that are sometimes not a number.
const KEPT_CONFIG: &str = r#"
[packet_time]
code = "unix"
byte_offset = 6
coarse_bytes = 4
require_secondary_header = false

[[packet]]
apid = 16
name = "HK"
  [[packet.field]]
  name = "V"
  bit_offset = 112
  bit_length = 16
  keep = true
  [[packet.field]]
  name = "MODE"
  bit_offset = 128
  bit_length = 8
  labels = { "0" = "OFF", "1" = "ON" }
  keep = true
  [[packet.field]]
  name = "NAME"
  bit_offset = 136
  bit_length = 32
  kind = "ascii"
  keep = true
  [[packet.field]]
  name = "ARR"
  bit_offset = 168
  bit_length = 8
  count = 3
  keep = true
  [[packet.field]]
  name = "F"
  bit_offset = 192
  bit_length = 32
  kind = "float"
  keep = true

[[packet]]
apid = 18
name = "RARE"
  [[packet.field]]
  name = "V"
  bit_offset = 112
  bit_length = 16
  keep = true

[[packet]]
apid = 17
name = "TINY"
  [[packet.field]]
  name = "B"
  bit_offset = 48
  bit_length = 8
  keep = true
"#;

const T0: i64 = 1_767_225_600_000_000_000;

fn kept_entry(apid: u16, i: u32, receive_ns: i64, packet_ns: i64) -> Vec<u8> {
    let mut time = ((packet_ns / 1_000_000_000) as u32).to_be_bytes().to_vec();
    time.extend_from_slice(&(((packet_ns % 1_000_000_000) / 1_000) as u32).to_be_bytes());
    let mut body = ((i * 7_919 % 65_536) as u16).to_be_bytes().to_vec();
    body.push((i % 2) as u8);
    body.extend_from_slice(if i.is_multiple_of(3) {
        b"UNIT"
    } else {
        b"spar"
    });
    body.extend_from_slice(&[(i % 5) as u8, 7, (i % 251) as u8]);
    let f = if i.is_multiple_of(97) {
        f32::NAN
    } else {
        i as f32 * 0.25 - 100.0
    };
    body.extend_from_slice(&f.to_be_bytes());
    let packet = timed_packet(apid, (i % 16_384) as u16, &time, &body);
    cosmos4_entry(receive_ns, "UNIT", "HK", &packet)
}

/// Run `a`: a dense file, a sparse one from another source, and plain
/// packets with no time and no label; run `b`: the demo run. Then a file
/// of run `a` is read again, shorter.
fn stored() -> Scratch {
    let s = Scratch::new();
    s.write("a/packetlane.toml", KEPT_CONFIG.as_bytes());
    let mut dense = cosmos4_header(true, "kept", "bench");
    for i in 0..6_000u32 {
        let r = T0 + i64::from(i) * 300_000;
        let apid = if i % 100 == 50 { 18 } else { 16 };
        // Some packets share a receive time, so that ties are ordered by id.
        let r = if i % 10 == 3 { r - 300_000 } else { r };
        dense.extend(kept_entry(
            apid,
            i,
            r,
            r - 40_000_000 - i64::from(i % 13) * 1_000,
        ));
    }
    s.write("a/bench/dense.bin", &dense);
    let sparse = |n: u32| {
        let mut out = cosmos4_header(true, "kept", "other");
        for i in 0..n {
            let r = T0 + i64::from(i) * 10_000_000 + 3;
            out.extend(kept_entry(16, i, r, r - 1_000_000 * i64::from(i % 50)));
        }
        out
    };
    s.write("a/other/sparse.bin", &sparse(300));
    let mut tiny = Source::new(17, 0, 2);
    let bytes: Vec<u8> = (0..50).flat_map(|_| tiny.emit()).collect();
    s.write("a/raw/tiny.bin", &bytes);
    for file in demo_run(30) {
        s.write(&format!("b/{}", file.rel), &file.bytes);
    }
    s.ingest("a");
    s.ingest("b");
    // Read again, shorter: its rows go, and its new ones take new ids.
    s.write("a/other/sparse.bin", &sparse(200));
    s.ingest("a");
    s
}

/// The statement for the segment-backed tables and for the oracle ones.
fn both(sql: &str) -> (String, String) {
    let mut ours = sql.to_string();
    let mut oracle = sql.to_string();
    for (key, table) in [
        ("{PV}", "packet_view"),
        ("{VV}", "value_view"),
        ("{P}", "packets"),
        ("{V}", "field_values"),
    ] {
        ours = ours.replace(key, table);
        oracle = oracle.replace(key, &format!("oracle_{table}"));
    }
    (ours, oracle)
}

fn same_cell(a: &Cell, b: &Cell) -> bool {
    match (a, b) {
        (Cell::Real(x), Cell::Real(y)) => {
            x == y || (x - y).abs() <= 1e-9 * x.abs().max(y.abs()) || (x.is_nan() && y.is_nan())
        }
        _ => a == b,
    }
}

fn same_rows(a: &[Vec<Cell>], b: &[Vec<Cell>]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same_cell(p, q)))
}

fn sorted(t: &Table) -> Vec<Vec<Cell>> {
    let mut rows = t.rows.clone();
    rows.sort_by_key(|r| format!("{r:?}"));
    rows
}

/// Runs the statement over both, and fails unless the rows agree: in
/// order if it orders them, as a set otherwise. Returns how many rows.
fn compare(reader: &Store, sql: &str) -> usize {
    let (ours, oracle) = both(sql);
    let want = reader
        .query_user(&oracle, 1_000_000)
        .unwrap_or_else(|e| panic!("oracle: {e}\n{oracle}"));
    let got = reader
        .query_user(&ours, 1_000_000)
        .unwrap_or_else(|e| panic!("{e}\n{ours}"));
    let ordered = sql.to_ascii_lowercase().contains("order by");
    let agree = if ordered {
        same_rows(&got.rows, &want.rows)
    } else {
        same_rows(&sorted(&got), &sorted(&want))
    };
    if !agree {
        let n = got.rows.len().max(want.rows.len());
        let at = (0..n)
            .find(|&i| match (got.rows.get(i), want.rows.get(i)) {
                (Some(a), Some(b)) => !same_rows(std::slice::from_ref(a), std::slice::from_ref(b)),
                _ => true,
            })
            .unwrap_or(0);
        panic!(
            "{ours}\n{} rows, oracle {}; first difference at {at}:\n  {:?}\n  oracle {:?}",
            got.rows.len(),
            want.rows.len(),
            got.rows.get(at),
            want.rows.get(at)
        );
    }
    want.rows.len()
}

/// The statement the page's query builder writes (see `buildSql` in
/// `web/app.js`).
fn builder(view: &str, cols: &[&str], filters: &[String], sort: Option<(&str, bool)>) -> String {
    let sort_as = |c: &str| match c {
        "receive_time" => "receive_ns".to_string(),
        "packet_time" => "packet_ns".to_string(),
        other => other.to_string(),
    };
    let mut sql = format!("select {}\nfrom {view}", cols.join(", "));
    if !filters.is_empty() {
        sql += &format!("\nwhere {}", filters.join("\n  and "));
    }
    sql += "\norder by ";
    if let Some((c, desc)) = sort {
        sql += &format!("{}{}, ", sort_as(c), if desc { " desc" } else { "" });
    }
    sql + "id\nlimit 100"
}

/// A `like` filter as the builder writes it.
fn like(col: &str, value: &str) -> String {
    format!("{col} like '%{value}%' escape '\\'")
}

const PACKET_COLS: [&str; 11] = [
    "source",
    "file",
    "apid",
    "type",
    "seq",
    "length",
    "receive_time",
    "packet_time",
    "label",
    "idx",
    "offset",
];
const VALUE_COLS: [&str; 10] = [
    "source",
    "file",
    "apid",
    "packet",
    "field",
    "value",
    "text",
    "receive_time",
    "packet_time",
    "idx",
];

/// A view the builder reads: its name, columns, filters and sort columns.
type Shape = (
    &'static str,
    &'static [&'static str],
    Vec<String>,
    Vec<&'static str>,
);

#[test]
fn every_query_builder_shape_gives_what_the_tables_gave() {
    let s = stored();
    let reader = s.reader();
    let run = format!("run = '{}'", s.root("a"));
    let time = "receive_time > '2026-01-01T00:00:00.900'".to_string();
    let shapes: [Shape; 2] = [
        (
            "{PV}",
            &PACKET_COLS,
            vec![
                time.clone(),
                "apid = 16".into(),
                like("file", "dense"),
                "seq >= 1000".into(),
                "label = 'UNIT HK'".into(),
                "type = 'tm'".into(),
            ],
            vec!["receive_time", "packet_time", "seq", "idx", "label"],
        ),
        (
            "{VV}",
            &VALUE_COLS,
            vec![
                time,
                "apid = 18".into(),
                "field = 'V'".into(),
                "value > 30000".into(),
                "value <= -50".into(),
                "packet = 'RARE'".into(),
                like("text", "UN"),
            ],
            vec!["receive_time", "packet_time", "value", "field", "idx"],
        ),
    ];
    let mut statements = 0;
    let mut rows = 0;
    for (view, cols, filters, sorts) in &shapes {
        // No filter at all, the run alone, each filter with the run, and
        // all of them.
        let mut sets: Vec<Vec<String>> = vec![vec![], vec![run.clone()]];
        for f in filters {
            sets.push(vec![run.clone(), f.clone()]);
            sets.push(vec![f.clone()]);
        }
        sets.push(
            std::iter::once(run.clone())
                .chain(filters.iter().take(3).cloned())
                .collect(),
        );
        for set in &sets {
            let mut orders: Vec<Option<(&str, bool)>> = vec![None];
            for s in sorts {
                orders.push(Some((s, false)));
                orders.push(Some((s, true)));
            }
            for order in orders {
                rows += compare(&reader, &builder(view, cols, set, order));
                statements += 1;
            }
        }
    }
    assert!(
        statements > 150 && rows > 5_000,
        "{statements} statements, {rows} rows"
    );
}

#[test]
fn statements_over_the_tables_give_what_the_tables_gave() {
    let s = stored();
    let reader = s.reader();
    let t = |ms: i64| T0 + ms * 1_000_000;
    let exact: i64 = reader
        .query_user("SELECT receive_ns FROM packets WHERE id = 2000", 1)
        .unwrap()
        .rows[0][0]
        .int()
        .unwrap();
    let last: i64 = reader
        .query_user("SELECT MAX(id) FROM packets", 1)
        .unwrap()
        .rows[0][0]
        .int()
        .unwrap();
    let statements = vec![
        // Point lookups and ranges of ids.
        "SELECT * FROM {P} WHERE id = 5".to_string(),
        "SELECT * FROM {P} WHERE rowid = 77".into(),
        format!("SELECT * FROM {{P}} WHERE id = {last}"),
        format!("SELECT * FROM {{P}} WHERE id = {}", last + 1),
        "SELECT * FROM {P} WHERE id BETWEEN 100 AND 250 ORDER BY id".into(),
        "SELECT id, lane_id FROM {P} WHERE id > 5990 ORDER BY id".into(),
        "SELECT id FROM {P} WHERE id >= 5990 AND id < 6010 ORDER BY id DESC".into(),
        "SELECT id FROM {P} WHERE id < 10 OR id > 6300 ORDER BY id".into(),
        "SELECT * FROM {P} WHERE id IN (1, 77, 6001, 6100, 99999) ORDER BY id".into(),
        "SELECT * FROM {P} WHERE id = -5".into(),
        "SELECT * FROM {P} ORDER BY id DESC LIMIT 7".into(),
        "SELECT * FROM {P} ORDER BY rowid LIMIT 7".into(),
        // Values of another type than the column's.
        "SELECT id FROM {P} WHERE id = '12'".into(),
        "SELECT id FROM {P} WHERE id = 12.0".into(),
        "SELECT id FROM {P} WHERE id = 12.5".into(),
        "SELECT id FROM {P} WHERE id > 12.5 AND id < 15.5 ORDER BY id".into(),
        "SELECT id FROM {P} WHERE id > 'x' LIMIT 3".into(),
        "SELECT id FROM {P} WHERE id > NULL".into(),
        "SELECT COUNT(*) FROM {P} WHERE lane_id = '2'".into(),
        "SELECT COUNT(*) FROM {P} WHERE file_id = 2.0".into(),
        "SELECT COUNT(*) FROM {P} WHERE file_id = 1.0".into(),
        "SELECT COUNT(*) FROM {P} WHERE lane_id = 2.0".into(),
        "SELECT COUNT(*) FROM {V} WHERE file_id = 1.0".into(),
        format!(
            "SELECT COUNT(*) FROM {{P}} WHERE receive_ns > '{}'",
            t(1000)
        ),
        // By file and by lane.
        "SELECT id, file_id, idx FROM {P} WHERE file_id = 2 ORDER BY id LIMIT 50".into(),
        "SELECT COUNT(*), MIN(id), MAX(id), MIN(idx), MAX(idx) FROM {P} WHERE file_id = 3".into(),
        "SELECT * FROM {P} WHERE file_id = 999".into(),
        "SELECT COUNT(*), SUM(length) FROM {P} WHERE lane_id = 2".into(),
        "SELECT lane_id, COUNT(*) FROM {P} WHERE lane_id IN (1, 3, 5) GROUP BY 1 ORDER BY 1".into(),
        format!(
            "SELECT id FROM {{P}} WHERE lane_id = 2 AND receive_ns > {} ORDER BY id LIMIT 20",
            t(600)
        ),
        // By time.
        format!(
            "SELECT id, receive_ns FROM {{P}} WHERE receive_ns BETWEEN {} AND {} ORDER BY receive_ns, id",
            t(300),
            t(400)
        ),
        format!(
            "SELECT id FROM {{P}} WHERE packet_ns >= {} AND packet_ns < {} ORDER BY packet_ns, id",
            t(100),
            t(130)
        ),
        format!(
            "SELECT id, lane_id FROM {{P}} WHERE receive_ns > {} ORDER BY receive_ns DESC, id LIMIT 40",
            t(900)
        ),
        format!(
            "SELECT id FROM {{P}} WHERE receive_ns < {} ORDER BY receive_ns DESC, id DESC LIMIT 40",
            t(900)
        ),
        format!("SELECT id FROM {{P}} WHERE receive_ns = {exact}"),
        format!(
            "SELECT COUNT(*) FROM {{P}} WHERE receive_ns > {} AND receive_ns < {}",
            t(9),
            t(5)
        ),
        format!("SELECT * FROM {{P}} WHERE receive_ns > {}", i64::MAX - 1),
        "SELECT COUNT(*) FROM {P} WHERE receive_ns < 1e30 AND packet_ns > -1e30".into(),
        "SELECT COUNT(*) FROM {P} WHERE id < 1e300".into(),
        // Ordered by time with no range: packets without the time first
        // when ascending, last when descending.
        "SELECT id, receive_ns FROM {P} ORDER BY receive_ns, id LIMIT 80".into(),
        "SELECT id, receive_ns FROM {P} ORDER BY receive_ns DESC, id LIMIT 80".into(),
        "SELECT id, packet_ns FROM {P} ORDER BY packet_ns, id DESC LIMIT 80".into(),
        "SELECT id, packet_ns FROM {P} ORDER BY packet_ns DESC, id DESC LIMIT 80".into(),
        "SELECT id FROM {P} ORDER BY receive_ns, id".into(),
        "SELECT id FROM {P} ORDER BY packet_ns DESC, id".into(),
        // Nulls.
        "SELECT * FROM {P} WHERE receive_ns IS NULL ORDER BY id".into(),
        "SELECT COUNT(*) FROM {P} WHERE packet_ns IS NULL".into(),
        "SELECT COUNT(*), COUNT(label), COUNT(apid) FROM {P}".into(),
        "SELECT typeof(receive_ns), typeof(label), typeof(apid), typeof(seq), COUNT(*)
         FROM {P} GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4"
            .into(),
        // Aggregates and full scans.
        "SELECT COUNT(*) FROM {P}".into(),
        "SELECT COUNT(*) FROM {V}".into(),
        "SELECT COUNT(*) FROM {P} p, {V} v WHERE v.packet_id = p.id".into(),
        "SELECT id, file_id, idx FROM {P} ORDER BY id".into(),
        "SELECT id, idx FROM {P} ORDER BY id DESC".into(),
        "SELECT id FROM {P} WHERE file_id = 2 ORDER BY id DESC".into(),
        "SELECT apid, ptype, COUNT(*), SUM(length), MIN(offset), MAX(seq), SUM(sum % 1000)
         FROM {P} GROUP BY 1, 2 ORDER BY 1, 2"
            .into(),
        "SELECT label, COUNT(*) FROM {P} GROUP BY 1 ORDER BY 1".into(),
        "SELECT DISTINCT lane_id FROM {P} ORDER BY 1".into(),
        // Nothing narrows these.
        "SELECT id FROM {P} WHERE (sum % 7) = 3 ORDER BY id".into(),
        "SELECT id FROM {P} WHERE length + idx = 40".into(),
        // Joins.
        "SELECT p.id, f.rel, l.source FROM {P} p JOIN files f ON f.id = p.file_id
         JOIN lanes l ON l.id = p.lane_id WHERE l.apid = 18 ORDER BY p.id"
            .into(),
        "SELECT l.id, COUNT(p.id) FROM lanes l LEFT JOIN {P} p ON p.lane_id = l.id
         GROUP BY l.id ORDER BY l.id"
            .into(),
        "SELECT f.rel, COUNT(*) FROM files f JOIN {P} p ON p.file_id = f.id GROUP BY 1 ORDER BY 1"
            .into(),
        "SELECT x.id, p.receive_ns, p.packet_ns FROM findings x LEFT JOIN {P} p
         ON p.id = x.packet_id ORDER BY x.id"
            .into(),
        "SELECT a.id, b.id FROM {P} a JOIN {P} b ON b.id = a.id + 1
         WHERE a.id BETWEEN 10 AND 20 ORDER BY a.id"
            .into(),
        // Kept values.
        "SELECT * FROM {V} WHERE packet_id = 1234".into(),
        "SELECT * FROM {V} WHERE packet_id BETWEEN 10 AND 40".into(),
        "SELECT * FROM {V} WHERE packet_id > 6250".into(),
        "SELECT packet_id, field, num FROM {V} WHERE packet_id < 30 ORDER BY packet_id".into(),
        "SELECT packet, field, COUNT(*), COUNT(num), COUNT(text), round(SUM(num), 3), MIN(num)
         FROM {V} GROUP BY 1, 2 ORDER BY 1, 2"
            .into(),
        "SELECT * FROM {V} WHERE field = 'V' AND num > 30000 ORDER BY packet_id LIMIT 50".into(),
        "SELECT * FROM {V} WHERE field = 'NAME' AND text = 'UNIT'".into(),
        "SELECT packet_id FROM {V} WHERE field = 'F' AND num IS NULL".into(),
        "SELECT * FROM {V} WHERE packet = 'RARE' AND field = 'V' ORDER BY packet_id".into(),
        "SELECT COUNT(*) FROM {V} WHERE field = 'v' COLLATE NOCASE".into(),
        "SELECT COUNT(*) FROM {V} WHERE field = 5".into(),
        "SELECT COUNT(*) FROM {V} WHERE field = 'ARR[1]'".into(),
        "SELECT COUNT(*) FROM {V} WHERE field = 'NOPE'".into(),
        "SELECT COUNT(*) FROM {V} WHERE num = 7".into(),
        "SELECT COUNT(*) FROM {V} WHERE num = '7'".into(),
        "SELECT COUNT(*) FROM {V} WHERE num BETWEEN -50.5 AND 10".into(),
        "SELECT COUNT(*) FROM {V} WHERE num > 9007199254740993".into(),
        "SELECT COUNT(*) FROM {V} WHERE num IS NOT NULL AND text IS NOT NULL".into(),
        "SELECT * FROM {V} WHERE file_id = 3".into(),
        "SELECT COUNT(*) FROM {V} WHERE file_id = 1 AND field = 'MODE' AND num = 1".into(),
        "SELECT typeof(num), typeof(text), COUNT(*) FROM {V} GROUP BY 1, 2 ORDER BY 1, 2".into(),
        "SELECT v.field, p.apid, COUNT(*) FROM {V} v JOIN {P} p ON p.id = v.packet_id
         WHERE p.lane_id = 3 GROUP BY 1, 2 ORDER BY 1, 2"
            .into(),
        "SELECT p.id, COUNT(v.packet_id) FROM {P} p LEFT JOIN {V} v ON v.packet_id = p.id
         WHERE p.id BETWEEN 1 AND 300 GROUP BY p.id ORDER BY p.id"
            .into(),
        "SELECT COUNT(*) FROM {P} WHERE id IN
         (SELECT packet_id FROM {V} WHERE field = 'MODE' AND num = 1)"
            .into(),
        // Either of two, which SQLite may answer from two plans joined by
        // rowid.
        "SELECT COUNT(*) FROM {V} WHERE field = 'MODE' OR packet_id < 100".into(),
        "SELECT COUNT(*) FROM {P} WHERE lane_id = 2 OR file_id = 3".into(),
        "SELECT COUNT(*) FROM {P} WHERE id = 3 OR receive_ns IS NULL".into(),
        // The views.
        "SELECT * FROM {PV} ORDER BY id LIMIT 20".into(),
        "SELECT * FROM {PV} WHERE id = 4000".into(),
        "SELECT * FROM {VV} WHERE field = 'MODE' ORDER BY id LIMIT 20".into(),
        "SELECT * FROM {VV} WHERE value > 1000 AND field = 'V' ORDER BY id".into(),
        "SELECT run, source, COUNT(*) FROM {PV} GROUP BY 1, 2 ORDER BY 1, 2".into(),
        "SELECT run, field, COUNT(*), round(SUM(value), 3) FROM {VV} GROUP BY 1, 2 ORDER BY 1, 2"
            .into(),
    ];
    for sql in &statements {
        compare(&reader, sql);
    }
}

/// Kept values in order of number, either way and then packet id either
/// way, from the value order of the series a field names, merged across
/// series and segments: ties, values without a number (first ascending,
/// last descending), values with a text, values of packets with no time,
/// bounds on the number and the packet id, limits. And values of a field
/// between two numbers, gathered from the value order and handed out in
/// packet order.
#[test]
fn kept_values_in_order_of_number_are_what_the_tables_gave() {
    let s = stored();
    let reader = s.reader();
    let cols = "packet_id, file_id, packet, field, num, text";
    let mut statements = Vec::new();
    for (filter, limit) in [
        // Two series named V (HK and RARE), no ties within a file, ties
        // across files.
        ("field = 'V'", ""),
        ("field = 'V'", " LIMIT 7"),
        ("field = 'V' AND packet = 'RARE'", ""),
        // Two numbers only, each thousands of times, with a text.
        ("field = 'MODE'", ""),
        ("field = 'MODE'", " LIMIT 50"),
        // Floats, some not a number: values without one.
        ("field = 'F'", ""),
        ("field = 'F'", " LIMIT 30"),
        // Texts with no number at all.
        ("field = 'NAME'", ""),
        // Packets with no time.
        ("field = 'B'", ""),
        ("field = 'ARR[1]'", ""),
        // Bounds on the number, the packet id and the file.
        ("field = 'V' AND num BETWEEN 100 AND 20000", ""),
        ("field = 'V' AND num > 30000", " LIMIT 10"),
        ("field = 'F' AND num >= -60.25 AND num < 1.5", ""),
        ("field = 'MODE' AND num = 1", " LIMIT 20"),
        ("field = 'V' AND packet_id BETWEEN 100 AND 3000", ""),
        ("field = 'V' AND file_id = 1", ""),
        ("field = 'F' AND num > 1e300", ""),
        ("field = 'NOPE'", ""),
        ("field = 'V' AND packet = 'NOPE'", ""),
    ] {
        for order in [
            "num, packet_id",
            "num DESC, packet_id",
            "num, packet_id DESC",
            "num DESC, packet_id DESC",
        ] {
            statements.push(format!(
                "SELECT {cols} FROM {{V}} WHERE {filter} ORDER BY {order}{limit}"
            ));
        }
    }
    // Ordered by number alone, where no two values of the field are equal
    // (so the order of ties cannot differ), and through the view.
    statements.push(format!(
        "SELECT {cols} FROM {{V}} WHERE field = 'V' AND file_id = 1 ORDER BY num DESC"
    ));
    statements.push(format!(
        "SELECT {cols} FROM {{V}} WHERE field = 'V' AND file_id = 1 ORDER BY num LIMIT 5"
    ));
    statements.push(
        "SELECT * FROM {VV} WHERE field = 'MODE' ORDER BY value DESC, id LIMIT 40".to_string(),
    );
    statements.push("SELECT * FROM {VV} WHERE field = 'F' ORDER BY value, id LIMIT 40".to_string());
    // Between two numbers, in packet order.
    for filter in [
        "field = 'V' AND num > 60000",
        "field = 'V' AND num < 100",
        "field = 'F' AND num BETWEEN -50 AND -40",
        "field = 'MODE' AND num = 1",
        "field = 'V' AND packet = 'RARE' AND num >= 0",
        "field = 'V' AND num > 1000 AND packet_id > 3000",
        "field = 'B' AND num >= 0",
        "field = 'NAME' AND num >= 0",
    ] {
        statements.push(format!(
            "SELECT {cols} FROM {{V}} WHERE {filter} ORDER BY packet_id"
        ));
        statements.push(format!("SELECT {cols} FROM {{V}} WHERE {filter}"));
    }
    // A join that looks each packet's values up: a range of packets is
    // read in packet order, not gathered from the value order.
    statements.push(
        "SELECT p.id, v.num FROM {P} p CROSS JOIN {V} v ON v.packet_id = p.id
         WHERE v.field = 'V' AND v.num > 100 ORDER BY p.id"
            .to_string(),
    );
    let mut rows = 0;
    for sql in &statements {
        rows += compare(&reader, sql);
    }
    assert!(rows > 50_000, "{rows}");
}

/// Thousands of packets of one segment at one receive time, more than a
/// reader holds, ordered by that time and then id the other way.
#[test]
fn many_packets_at_one_time_order_either_way() {
    let s = Scratch::new();
    s.write("t/packetlane.toml", KEPT_CONFIG.as_bytes());
    let mut log = cosmos4_header(true, "kept", "bench");
    for i in 0..9_000u32 {
        let r = if i < 8_500 { T0 } else { T0 + i64::from(i) };
        log.extend(kept_entry(16, i, r, r - i64::from(i % 3)));
    }
    s.write("t/bench/same.bin", &log);
    s.ingest("t");
    let reader = s.reader();
    for order in [
        "receive_ns DESC, id",
        "receive_ns, id DESC",
        "receive_ns DESC, id DESC",
        "packet_ns DESC, id",
    ] {
        let sql = format!("SELECT id, receive_ns, packet_ns FROM {{P}} ORDER BY {order}");
        assert_eq!(compare(&reader, &sql), 9_000, "{sql}");
    }
}

/// The plan SQLite takes, one step a line.
fn plan(reader: &Store, sql: &str) -> String {
    reader
        .query_user(&format!("EXPLAIN QUERY PLAN {sql}"), 100)
        .unwrap()
        .rows
        .iter()
        .map(|r| r[3].text().unwrap_or("").to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The query builder's statements read the tables in the order asked for,
/// and look packets up by id, so a limit stops them early: nothing is
/// sorted afterwards, and nothing is read whole for each row.
#[test]
fn the_query_builder_is_answered_without_sorting_or_scanning_per_row() {
    let s = stored();
    let reader = s.reader();
    let run = format!("run = '{}'", s.root("a"));
    let cases = [
        builder(
            "packet_view",
            &PACKET_COLS,
            std::slice::from_ref(&run),
            None,
        ),
        builder("value_view", &VALUE_COLS, std::slice::from_ref(&run), None),
        builder(
            "value_view",
            &VALUE_COLS,
            &[run.clone(), "field = 'V'".into(), "value > 3".into()],
            None,
        ),
        builder(
            "packet_view",
            &PACKET_COLS,
            std::slice::from_ref(&run),
            Some(("receive_time", false)),
        ),
        builder(
            "packet_view",
            &PACKET_COLS,
            std::slice::from_ref(&run),
            Some(("packet_time", true)),
        ),
    ];
    for sql in &cases {
        let steps = plan(&reader, sql);
        assert!(!steps.contains("TEMP B-TREE"), "{sql}\n{steps}");
        // The virtual table is the one thing read whole, in order; every
        // other step is a lookup, packets by id ("i=", as the plan
        // describes the constraint it takes).
        let scans: Vec<&str> = steps
            .lines()
            .filter(|l| !l.starts_with("SEARCH") && !l.ends_with(":i="))
            .collect();
        assert_eq!(scans.len(), 1, "{sql}\n{steps}");
        assert!(
            scans[0].starts_with("SCAN p VIRTUAL TABLE")
                || scans[0].starts_with("SCAN v VIRTUAL TABLE"),
            "{sql}\n{steps}"
        );
    }
    // Sorted by value with a field (and a packet): read in order of number
    // (plan 1, either way: 3 is descending), nothing sorted afterwards.
    for (filters, desc, index) in [
        (
            vec![run.clone(), "field = 'V'".to_string()],
            false,
            "INDEX 1:",
        ),
        (
            vec![run.clone(), "field = 'V'".to_string()],
            true,
            "INDEX 3:",
        ),
        (
            vec![
                run.clone(),
                "field = 'V'".to_string(),
                "packet = 'HK'".to_string(),
            ],
            true,
            "INDEX 3:",
        ),
        (
            vec!["field = 'MODE'".to_string(), "value > 0".to_string()],
            false,
            "INDEX 1:",
        ),
    ] {
        let sql = builder("value_view", &VALUE_COLS, &filters, Some(("value", desc)));
        let steps = plan(&reader, &sql);
        assert!(!steps.contains("TEMP B-TREE"), "{sql}\n{steps}");
        // The run is one row looked up first; the values are what is read.
        let scans: Vec<&str> = steps
            .lines()
            .filter(|l| l.starts_with("SCAN v VIRTUAL TABLE"))
            .collect();
        assert!(
            scans.len() == 1 && scans[0].contains(index),
            "{sql}\n{steps}"
        );
    }
    for (sql, index) in [
        (
            "SELECT * FROM field_values WHERE field = 'V' ORDER BY num DESC, packet_id DESC",
            "INDEX 7:",
        ),
        (
            "SELECT * FROM field_values WHERE field = 'V' ORDER BY num, packet_id DESC",
            "INDEX 5:",
        ),
    ] {
        let steps = plan(&reader, sql);
        assert!(
            !steps.contains("TEMP B-TREE") && steps.contains(index),
            "{sql}\n{steps}"
        );
    }
    // A count of every value reads only their places (plan 8).
    let steps = plan(&reader, "SELECT COUNT(*) FROM field_values");
    assert!(steps.contains("INDEX 8:"), "{steps}");
    let steps = plan(&reader, "SELECT COUNT(num) FROM field_values");
    assert!(!steps.contains("INDEX 8:"), "{steps}");
    // Nor for one file at a time, which as the inner loop of a join over
    // files would only be sorted again.
    let steps = plan(
        &reader,
        "SELECT * FROM field_values WHERE field = 'V' AND file_id = 1 ORDER BY num",
    );
    assert!(!steps.contains("INDEX 1:"), "{steps}");
    // Without a field the order of number is not claimed.
    let steps = plan(&reader, "SELECT * FROM field_values ORDER BY num");
    assert!(steps.contains("TEMP B-TREE"), "{steps}");

    // A value search by field and by value reads only the values, each
    // with its packet's columns: one table, nothing joined.
    for sql in [
        "SELECT * FROM value_view WHERE field = 'V' AND value > 3",
        "SELECT * FROM value_view WHERE value BETWEEN 3 AND 4",
    ] {
        let steps = plan(&reader, sql);
        let lines: Vec<&str> = steps.lines().collect();
        assert!(
            lines.len() == 1 && lines[0].starts_with("SCAN v VIRTUAL TABLE"),
            "{steps}"
        );
        assert!(
            lines[0].contains("n>") || lines[0].contains("ng"),
            "{steps}"
        );
    }
}

#[test]
fn the_tables_cannot_be_written() {
    let s = stored();
    let store = Store::open(&s.db()).unwrap();
    for sql in [
        "DELETE FROM packets WHERE id = 1",
        "UPDATE packets SET apid = 1",
        "INSERT INTO field_values (packet_id, file_id, packet, field) VALUES (1, 1, 'a', 'b')",
        "DROP TABLE packets",
    ] {
        let err = store.query(&Query::new(sql, vec![]), 10).unwrap_err();
        assert!(!err.to_string().is_empty(), "{sql}");
        assert!(s.reader().query_user(sql, 10).is_err(), "{sql}");
    }
    assert_eq!(
        store
            .query(&Query::new("SELECT COUNT(*) FROM packets", vec![]), 1)
            .unwrap()
            .rows[0][0],
        Cell::Int(6000 + 200 + 50 + count_demo(&store))
    );
}

fn count_demo(store: &Store) -> i64 {
    store
        .query(
            &Query::new(
                "SELECT COUNT(*) FROM oracle_packets p JOIN files f ON f.id = p.file_id
                 JOIN runs r ON r.id = f.run_id WHERE r.root LIKE '%/b'",
                vec![],
            ),
            1,
        )
        .unwrap()
        .rows[0][0]
        .int()
        .unwrap()
}

/// The progress handler that limits a statement's time does not run
/// inside a long read of a table; the tables look at the clock themselves.
#[test]
fn a_long_read_of_the_tables_is_stopped_at_the_time_limit() {
    let s = stored();
    let reader = Store::open_read_only(&s.db(), Duration::from_millis(1)).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    // Nothing matches, so no row comes back to SQLite while it reads.
    let err = reader
        .query_user("SELECT COUNT(*) FROM field_values WHERE num > 1e300", 10)
        .unwrap_err();
    assert!(err.to_string().contains("time limit"), "{err}");
    // The same statement with time to spare.
    assert_eq!(
        s.reader()
            .query_user("SELECT COUNT(*) FROM field_values WHERE num > 1e300", 10)
            .unwrap()
            .rows[0][0],
        Cell::Int(0)
    );
}

#[test]
fn a_missing_segment_is_an_error() {
    let s = stored();
    let folder = s.db().with_file_name("store.db.seg");
    let reader = s.reader();
    let name = reader
        .query_user("SELECT name FROM segments ORDER BY first_packet LIMIT 1", 1)
        .unwrap()
        .rows[0][0]
        .text()
        .unwrap()
        .to_string();
    fs::write(folder.join(&name), b"not a segment").unwrap();
    for sql in [
        "SELECT COUNT(*) FROM packets",
        "SELECT * FROM packets WHERE id = 1",
        "SELECT COUNT(*) FROM field_values",
        "SELECT COUNT(*) FROM packet_view",
    ] {
        let err = reader.query_user(sql, 10).unwrap_err().to_string();
        assert!(err.contains(&name), "{sql}: {err}");
    }
    fs::remove_file(folder.join(&name)).unwrap();
    let err = reader
        .query_user("SELECT COUNT(*) FROM packets", 10)
        .unwrap_err()
        .to_string();
    assert!(err.contains(&name), "{err}");
}

/// Nothing about the tables is in the file: a connection that does not
/// know them (as a stock `sqlite3` does not) opens it and reads the rest.
#[test]
fn the_file_holds_no_trace_of_the_tables() {
    let s = stored();
    let conn =
        rusqlite::Connection::open_with_flags(s.db(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let names: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE name IN ('packets', 'field_values')")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(names.is_empty(), "{names:?}");
    let files: i64 = conn
        .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
        .unwrap();
    assert!(files > 3);
    let err = conn
        .query_row("SELECT COUNT(*) FROM packets", [], |r| r.get::<_, i64>(0))
        .unwrap_err();
    assert!(err.to_string().contains("no such table"), "{err}");
    assert!(Path::new(&s.db()).exists());
}

/// A file read again after a reader listed the segments and before it
/// opened them: the reader finds the listed segment gone, reads the list
/// again and answers from the new one, for SQL and for the page's reads
/// alike.
#[test]
fn a_segment_replaced_after_it_was_listed_is_read_from_a_new_list() {
    use packetlane::pure::sql::Clock;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let s = stored();
    let db = s.db();
    let run = fs::canonicalize(s.0.join("a")).unwrap();
    let dense = run.join("bench/dense.bin");
    let original = fs::read(&dense).unwrap();
    // Each time the hook is armed, the dense file is read again twice:
    // shorter, then whole with its last byte changed, so that it ends as
    // long as before but not the same. A name a reader listed must not
    // come to mean the last of these.
    let armed = Arc::new(AtomicBool::new(false));
    let shorter = Arc::new(AtomicUsize::new(0));
    let mut reader = s.reader();
    // The connection learns the tables before the hook is set.
    reader
        .query_user("SELECT COUNT(*) FROM packets", 1)
        .unwrap();
    {
        let (armed, shorter) = (Arc::clone(&armed), Arc::clone(&shorter));
        let (db, run, dense) = (db.clone(), run.clone(), dense.clone());
        reader.after_listing(Box::new(move || {
            if !armed.swap(false, Ordering::SeqCst) {
                return;
            }
            let k = shorter.fetch_add(1, Ordering::SeqCst);
            let mut changed = original.clone();
            if let Some(last) = changed.last_mut() {
                *last = last.wrapping_add(k as u8 + 1);
            }
            for bytes in [&original[..original.len() * 2 / 3], &changed[..]] {
                fs::write(&dense, bytes).unwrap();
                let mut store = Store::open_with_oracle(&db).unwrap();
                ingest_targets(&mut store, std::slice::from_ref(&run), None, None, None).unwrap();
            }
        }));
    }
    let fresh = || s.reader();
    let sql = "SELECT COUNT(*), SUM(p.length), MAX(p.id), SUM(p.sum % 1000) FROM packets p JOIN files f ON f.id = p.file_id
               WHERE f.rel = 'bench/dense.bin'";
    armed.store(true, Ordering::SeqCst);
    let got = reader.query_user(sql, 10).unwrap();
    assert!(!armed.load(Ordering::SeqCst), "the file was not read again");
    assert_eq!(
        got.rows,
        fresh()
            .query_user(&sql.replace("packets", "oracle_packets"), 10)
            .unwrap()
            .rows
    );

    let (from, to) = (T0, T0 + 2_000_000_000);
    type Read<'a> = Box<dyn Fn(&Store) -> Table + 'a>;
    let reads: Vec<(&str, Read)> = vec![
        (
            "density",
            Box::new(|r| r.packet_density(1, Clock::Receive, from, to, 50).unwrap()),
        ),
        (
            "items",
            Box::new(|r| r.packet_items(1, Clock::Packet, from, to, 100).unwrap()),
        ),
        (
            "series",
            Box::new(|r| {
                r.series(1, Clock::Receive, 1, Some(("HK", "V")), from, to, 20)
                    .unwrap()
            }),
        ),
        ("detail", Box::new(|r| r.packet_detail(6_400).unwrap())),
        ("values", Box::new(|r| r.packet_values(6_400).unwrap())),
        ("findings", Box::new(|r| r.run_findings(1, 1000).unwrap())),
    ];
    for (name, read) in &reads {
        armed.store(true, Ordering::SeqCst);
        let got = read(&reader);
        assert!(
            !armed.load(Ordering::SeqCst),
            "{name}: the file was not read again"
        );
        assert_eq!(got, read(&fresh()), "{name}");
    }
}

/// The page's reads of the segment files keep to a request's time as its
/// SQL does.
#[test]
fn the_pages_reads_of_the_segment_files_stop_at_the_time_limit() {
    use packetlane::pure::sql::Clock;
    let s = stored();
    let (from, to) = (T0 - 1_000_000_000, T0 + 4_000_000_000);
    let late = Store::open_read_only(&s.db(), Duration::from_millis(1)).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    let in_time = s.reader();
    type Read = fn(&Store, i64, i64) -> packetlane::shell::store::Result<Table>;
    let reads: [(&str, Read); 3] = [
        ("density", |r, from, to| {
            r.packet_density(1, Clock::Receive, from, to, 7)
        }),
        ("items", |r, from, to| {
            r.packet_items(1, Clock::Packet, from, to, 100_000)
        }),
        ("series", |r, from, to| {
            r.series(1, Clock::Receive, 1, Some(("HK", "V")), from, to, 3)
        }),
    ];
    for (name, read) in reads {
        let err = read(&late, from, to).unwrap_err().to_string();
        assert!(err.contains("time limit"), "{name}: {err}");
        assert!(!read(&in_time, from, to).unwrap().rows.is_empty(), "{name}");
    }
}

// ---- several runs ---------------------------------------------------------

/// Runs of different sizes whose ids interleave: `a` and `b` as in
/// [`stored`] (a file of `a` read again after `b`, so its ids come after
/// `b`'s), then `c`, kept values an hour later than `a`'s, and `d`, a
/// short demo run.
fn several_runs() -> Scratch {
    let s = stored();
    s.write("c/packetlane.toml", KEPT_CONFIG.as_bytes());
    let mut log = cosmos4_header(true, "kept", "bench");
    for i in 0..2_500u32 {
        let r = T0 + 3_600_000_000_000 + i64::from(i) * 1_000_000;
        let apid = if i % 7 == 0 { 18 } else { 16 };
        log.extend(kept_entry(apid, i, r, r - 5_000_000));
    }
    s.write("c/bench/hour.bin", &log);
    s.ingest("c");
    for file in demo_run(60) {
        s.write(&format!("d/{}", file.rel), &file.bytes);
    }
    s.ingest("d");
    s
}

/// The query builder's statements for one run: each view with the run
/// alone, the run and each filter, and the run with a few filters at
/// once, each with no sort and with each sort either way.
fn builder_statements(run: &str) -> Vec<String> {
    let run = format!("run = '{run}'");
    let time = "receive_time > '2026-01-01T00:00:00.900'".to_string();
    let shapes: [Shape; 2] = [
        (
            "{PV}",
            &PACKET_COLS,
            vec![
                time.clone(),
                "packet_time <= '2026-01-01T01:00:01'".into(),
                "apid = 16".into(),
                "source = 'bench'".into(),
                "source = 'bench-b'".into(),
                "file = 'bench/dense.bin'".into(),
                like("file", "dense"),
                "seq >= 1000".into(),
                "label = 'UNIT HK'".into(),
                "type = 'tm'".into(),
                "idx < 30".into(),
            ],
            vec!["receive_time", "packet_time", "seq", "idx"],
        ),
        (
            "{VV}",
            &VALUE_COLS,
            vec![
                time,
                "apid = 18".into(),
                "source = 'bench'".into(),
                "file = 'bench/hour.bin'".into(),
                "field = 'V'".into(),
                "value > 30000".into(),
                "value <= -50".into(),
                "packet = 'RARE'".into(),
                like("text", "UN"),
            ],
            vec!["receive_time", "packet_time", "value", "field"],
        ),
    ];
    let mut out = Vec::new();
    for (view, cols, filters, sorts) in &shapes {
        let mut sets: Vec<Vec<String>> = vec![vec![run.clone()]];
        for f in filters {
            sets.push(vec![run.clone(), f.clone()]);
        }
        sets.push(
            std::iter::once(run.clone())
                .chain(filters.iter().take(3).cloned())
                .collect(),
        );
        for set in &sets {
            out.push(builder(view, cols, set, None));
            for s in sorts {
                out.push(builder(view, cols, set, Some((s, false))));
                out.push(builder(view, cols, set, Some((s, true))));
            }
        }
    }
    out
}

const RUNS: [&str; 4] = ["a", "b", "c", "d"];

/// In a store of several runs, every statement the query builder writes
/// for each run gives what the tables gave, in the same order; so do
/// statements over the views and tables that the columns the tables carry
/// for the views must not change.
#[test]
fn several_runs_give_what_the_tables_gave() {
    let s = several_runs();
    let reader = s.reader();
    let mut statements = 0;
    let mut rows = 0;
    for run in RUNS {
        for sql in builder_statements(&s.root(run)) {
            rows += compare(&reader, &sql);
            statements += 1;
        }
    }
    assert!(
        statements > 600 && rows > 20_000,
        "{statements} statements, {rows} rows"
    );
    let a = s.root("a");
    for sql in [
        "SELECT * FROM {PV} ORDER BY receive_time DESC LIMIT 100".to_string(),
        "SELECT * FROM {PV} ORDER BY receive_time LIMIT 100".into(),
        "SELECT * FROM {PV} ORDER BY packet_time DESC LIMIT 300".into(),
        format!("SELECT id, receive_time FROM {{PV}} WHERE run = '{a}' ORDER BY receive_time DESC"),
        "SELECT * FROM {VV} ORDER BY receive_time DESC LIMIT 50".into(),
        "SELECT COUNT(*) FROM {V} v JOIN {P} p ON p.id = v.packet_id WHERE p.receive_ns > 0".into(),
        "SELECT COUNT(*) FROM {PV}".into(),
        "SELECT COUNT(*) FROM {VV}".into(),
        "SELECT run, source, file, COUNT(*) FROM {PV} GROUP BY 1, 2, 3 ORDER BY 1, 2, 3".into(),
        "SELECT run, source, file, apid, COUNT(*) FROM {VV} GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4".into(),
        format!("SELECT COUNT(*) FROM {{PV}} WHERE run <> '{a}'"),
        "SELECT COUNT(*) FROM {PV} WHERE run = 'nowhere'".into(),
        "SELECT COUNT(*) FROM {PV} WHERE source = 'nobody'".into(),
        "SELECT COUNT(*) FROM {PV} WHERE run = 5".into(),
        "SELECT COUNT(*) FROM {PV} WHERE source = NULL".into(),
        "SELECT COUNT(*) FROM {PV} WHERE source = 'BENCH' COLLATE NOCASE".into(),
        "SELECT COUNT(*) FROM {PV} WHERE file = 'bench/dense.bin' AND source = 'other'".into(),
        "SELECT COUNT(*) FROM {PV} WHERE apid = 16 AND type = 'tc'".into(),
        "SELECT COUNT(*) FROM {PV} WHERE apid = '16'".into(),
        "SELECT COUNT(*) FROM {PV} WHERE apid IS NULL".into(),
        "SELECT COUNT(*) FROM {PV} WHERE ptype = 1".into(),
        // Times compared with numbers and patterns: the view's times
        // have no affinity, so a number is never equal to one.
        "SELECT COUNT(*) FROM {PV} WHERE receive_time > 2026".into(),
        "SELECT COUNT(*) FROM {PV} WHERE receive_time < 3000".into(),
        "SELECT COUNT(*) FROM {VV} WHERE packet_time >= 0".into(),
        "SELECT COUNT(*) FROM {PV} WHERE receive_time LIKE '2026-01-01T00:00:01%'".into(),
        "SELECT COUNT(*) FROM {PV} WHERE run = file".into(),
        "SELECT COUNT(*) FROM {PV} WHERE run > 'a'".into(),
        // Joins that name columns of both tables without saying which:
        // the columns the tables carry for the views must not make them
        // ambiguous, nor join them.
        "SELECT COUNT(*) FROM {P} NATURAL JOIN files".into(),
        "SELECT run_id, COUNT(*) FROM {P} p JOIN files f ON f.id = p.file_id GROUP BY 1 ORDER BY 1".into(),
        "SELECT source, COUNT(*) FROM {P} p JOIN lanes l ON l.id = p.lane_id GROUP BY 1 ORDER BY 1".into(),
        "SELECT rel, COUNT(*) FROM {V} v JOIN files f ON f.id = v.file_id GROUP BY 1 ORDER BY 1".into(),
        "SELECT COUNT(*) FROM {V} v JOIN {P} p USING (file_id) WHERE p.id < 30".into(),
        "SELECT COUNT(*) FROM {V} NATURAL JOIN {P} WHERE packet_id < 30 AND id < 40".into(),
        // A run or path given as a text is left to the table: it must give
        // only that run's rows, alone, twice, or from another table.
        format!("SELECT COUNT(*), SUM(length) FROM {{PV}} WHERE run = '{a}'"),
        format!("SELECT COUNT(*), SUM(value) FROM {{VV}} WHERE run = '{a}'"),
        format!("SELECT COUNT(*) FROM {{PV}} WHERE run = '{a}' AND run = '{}'", s.root("b")),
        format!("SELECT COUNT(*) FROM {{PV}} WHERE run = '{a}' AND file = 'bench/dense.bin'"),
        "SELECT COUNT(*), MIN(id), MAX(id) FROM {PV} WHERE file = 'bench/hour.bin'".into(),
        "SELECT COUNT(*) FROM {VV} WHERE file = 'nothing'".into(),
        "SELECT r.id, COUNT(*) FROM runs r JOIN {PV} p ON p.run = r.root GROUP BY 1 ORDER BY 1".into(),
        "SELECT f.id, COUNT(*) FROM files f JOIN {VV} v ON v.file = f.rel GROUP BY 1 ORDER BY 1".into(),
        format!("SELECT COUNT(*) FROM {{PV}} WHERE run = '{a}' COLLATE NOCASE"),
        format!("SELECT COUNT(*) FROM {{PV}} WHERE run IN ('{a}', '{}')", s.root("c")),
        "SELECT * FROM {P} WHERE id = 4000".into(),
        "SELECT * FROM {V} WHERE packet_id = 4000".into(),
    ] {
        compare(&reader, &sql);
    }
}

/// The plan step that reads a virtual table, if one.
fn table_scans(steps: &str) -> Vec<&str> {
    steps
        .lines()
        .filter(|l| l.contains("VIRTUAL TABLE"))
        .collect()
}

/// In a store of several runs, every statement the query builder writes
/// reads the table in the order asked for, nothing sorted afterwards
/// (except for a sort by a column no table holds in order), and reads only
/// the run asked for: the run is a constraint the table takes ("R=").
#[test]
fn several_runs_are_answered_from_the_run_alone_in_order() {
    let s = several_runs();
    let reader = s.reader();
    for run in RUNS {
        for sql in builder_statements(&s.root(run)) {
            let steps = plan(&reader, &both(&sql).0);
            let scans = table_scans(&steps);
            assert!(
                scans.first().is_some_and(|l| l.contains("R=")),
                "{sql}\n{steps}"
            );
            // A sort only by a column no table holds in order: the
            // sequence count, the index, a field, or a value of no
            // field in particular.
            let unsorted = ["order by seq", "order by idx", "order by field"]
                .iter()
                .any(|o| sql.contains(o))
                || (sql.contains("order by value") && !sql.contains("field ="));
            if !unsorted {
                assert!(!steps.contains("TEMP B-TREE"), "{sql}\n{steps}");
            }
        }
    }
}

/// The query builder's statements for one run read nothing of another
/// run's segments: with every other run's segment files gone, they give
/// what they gave before.
#[test]
fn several_runs_read_only_the_run_asked_for() {
    let s = several_runs();
    let folder = s.db().with_file_name("store.db.seg");
    let reader = s.reader();
    for run in RUNS {
        let root = s.root(run);
        let statements = builder_statements(&root);
        let before: Vec<Table> = statements
            .iter()
            .map(|sql| reader.query_user(&both(sql).0, 1000).unwrap())
            .collect();
        let others: Vec<String> = reader
            .query_user(
                &format!(
                    "SELECT s.name FROM segments s JOIN files f ON f.id = s.file_id
                     JOIN runs r ON r.id = f.run_id WHERE r.root <> '{root}'"
                ),
                1000,
            )
            .unwrap()
            .rows
            .iter()
            .map(|r| r[0].text().unwrap().to_string())
            .collect();
        assert!(!others.is_empty());
        let hidden = folder.with_file_name("hidden");
        fs::create_dir_all(&hidden).unwrap();
        for name in &others {
            fs::rename(folder.join(name), hidden.join(name)).unwrap();
        }
        for (sql, want) in statements.iter().zip(&before) {
            let got = reader
                .query_user(&both(sql).0, 1000)
                .unwrap_or_else(|e| panic!("{e}\n{sql}"));
            assert_eq!(&got, want, "{sql}");
        }
        // Without the run, they are missed.
        assert!(
            reader
                .query_user("SELECT COUNT(*) FROM packet_view", 1)
                .is_err()
        );
        for name in &others {
            fs::rename(hidden.join(name), folder.join(name)).unwrap();
        }
    }
}

/// A store last written by a build whose views joined `runs`, `files`,
/// `lanes` and `packets`: a connection that cannot write it shadows those
/// views with this build's, so the run reaches the table, and the rows are
/// the same.
#[test]
fn views_of_an_earlier_build_are_shadowed_when_reading() {
    let s = several_runs();
    let run = format!("run = '{}'", s.root("c"));
    let sql = builder(
        "packet_view",
        &PACKET_COLS,
        std::slice::from_ref(&run),
        None,
    );
    let values = builder("value_view", &VALUE_COLS, std::slice::from_ref(&run), None);
    let want = (
        s.reader().query_user(&sql, 1000).unwrap(),
        s.reader().query_user(&values, 1000).unwrap(),
    );
    assert!(
        s.reader()
            .query_user("SELECT COUNT(*) FROM sqlite_temp_master", 1)
            .unwrap()
            .rows[0][0]
            == Cell::Int(0)
    );
    {
        let conn = rusqlite::Connection::open(s.db()).unwrap();
        for (name, oracle) in [
            ("packet_view", "oracle_packet_view"),
            ("value_view", "oracle_value_view"),
        ] {
            let old: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE name = ?",
                    [oracle],
                    |r| r.get(0),
                )
                .unwrap();
            let old = old
                .replace(oracle, name)
                .replace("oracle_field_values", "field_values")
                .replace("oracle_packets", "packets");
            conn.execute_batch(&format!("DROP VIEW {name}; {old}"))
                .unwrap();
        }
    }
    let reader = s.reader();
    let temp = reader
        .query_user("SELECT name FROM sqlite_temp_master ORDER BY name", 10)
        .unwrap();
    assert_eq!(
        temp.rows,
        vec![
            vec![Cell::Text("packet_view".into())],
            vec![Cell::Text("value_view".into())]
        ]
    );
    assert!(
        plan(&reader, &sql).contains("R="),
        "{}",
        plan(&reader, &sql)
    );
    assert_eq!(reader.query_user(&sql, 1000).unwrap(), want.0);
    assert_eq!(reader.query_user(&values, 1000).unwrap(), want.1);
    // Opened for writing, the store takes this build's views again.
    drop(Store::open(&s.db()).unwrap());
    assert!(
        s.reader()
            .query_user("SELECT COUNT(*) FROM sqlite_temp_master", 1)
            .unwrap()
            .rows[0][0]
            == Cell::Int(0)
    );
}

/// The tables' times as text are SQLite's own `strftime`, byte for byte,
/// for any instant: random ones over the whole range, every millisecond of
/// a minute, the instants either side of half a millisecond, before 1970,
/// the ends of the range. And the least instant above a text is the one.
#[test]
fn times_as_text_are_sqlites() {
    use packetlane::pure::time::{least_ns_with_text_above, sqlite_time_text};
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let mut stmt = conn
        .prepare("SELECT strftime('%Y-%m-%dT%H:%M:%f', ?1 / 1000000000.0, 'unixepoch')")
        .unwrap();
    let mut sqlite = |ns: i64| -> Option<String> { stmt.query_row([ns], |r| r.get(0)).unwrap() };
    let mut instants: Vec<i64> = vec![i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX];
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..100_000 {
        instants.push(next() as i64);
    }
    for _ in 0..100_000 {
        // Around today, where the double has the least to spare.
        instants.push(T0 + (next() % 4_000_000_000_000_000) as i64 - 2_000_000_000_000_000);
    }
    for base in [
        T0,
        -86_400_000_000_123,
        951_782_400_000_000_000,
        4_102_444_799_999_000_000,
    ] {
        for k in 0..60_000i64 {
            instants.push(base + k * 1_000_000);
        }
        for k in 0..2_000i64 {
            let at = base + k * 1_000_000;
            for d in [
                -500_001, -500_000, -499_999, -1, 1, 499_999, 500_000, 500_001,
            ] {
                instants.push(at + d);
            }
        }
    }
    for &ns in &instants {
        assert_eq!(sqlite_time_text(ns), sqlite(ns), "{ns}");
    }
    for &ns in instants.iter().step_by(997) {
        let text = sqlite_time_text(ns).unwrap();
        for strict in [false, true] {
            let at = least_ns_with_text_above(text.as_bytes(), strict).unwrap();
            let shown = sqlite(at).unwrap();
            assert!(
                if strict { shown > text } else { shown >= text },
                "{text} {at}"
            );
            if at > i64::MIN {
                let before = sqlite(at - 1).unwrap();
                assert!(
                    if strict {
                        before <= text
                    } else {
                        before < text
                    },
                    "{text} {at}"
                );
            }
        }
    }
    assert_eq!(least_ns_with_text_above(b"9999", false), None);
    assert_eq!(least_ns_with_text_above(b"", false), Some(i64::MIN));
}

/// Thousands of packets in one millisecond of receive time, at times that
/// go up and down within it, more than a reader holds: ordered by the time
/// as text (as the views show it) they come by id within the millisecond,
/// either way, as SQLite's sort gave them; and ranges of that text are
/// what SQLite's comparisons give.
#[test]
fn many_packets_in_one_millisecond_order_by_id() {
    let s = Scratch::new();
    s.write("t/packetlane.toml", KEPT_CONFIG.as_bytes());
    let mut log = cosmos4_header(true, "kept", "bench");
    for i in 0..9_000u32 {
        // Within one millisecond for the first 8,500, at times in no order.
        let r = if i < 8_500 {
            T0 + 400_000 + i64::from((i * 7_919) % 99_991)
        } else {
            T0 + i64::from(i) * 1_000_000
        };
        log.extend(kept_entry(16, i, r, r - i64::from(i % 3)));
    }
    s.write("t/bench/same.bin", &log);
    s.ingest("t");
    let reader = s.reader();
    for order in [
        "receive_time DESC",
        "receive_time",
        "receive_time DESC, id DESC",
        "receive_time, id DESC",
        "receive_time DESC, id",
    ] {
        let sql = format!("SELECT id, receive_ns, receive_time FROM {{PV}} ORDER BY {order}");
        assert_eq!(compare(&reader, &sql), 9_000, "{sql}");
        compare(&reader, &format!("{sql} LIMIT 5000"));
        let values = format!("SELECT id, field, value FROM {{VV}} ORDER BY {order} LIMIT 9000");
        compare(&reader, &values);
    }
    // A bound in nanoseconds within the millisecond, with the order by the
    // text: the millisecond's packets come by id, not by time, so packets
    // inside the bound follow some outside it.
    for (bound, order) in [
        ("receive_ns <= 1767225600000450000", "receive_time"),
        ("receive_ns >= 1767225600000450000", "receive_time DESC"),
        (
            "receive_ns < 1767225600000450000",
            "receive_time DESC, id DESC",
        ),
        ("receive_ns > 1767225600000450000", "receive_time, id DESC"),
    ] {
        for view in ["{PV}", "{VV}"] {
            compare(
                &reader,
                &format!("SELECT id, receive_ns FROM {view} WHERE {bound} ORDER BY {order}"),
            );
        }
    }
    for filter in [
        "receive_time = '2026-01-01T00:00:00.000'",
        "receive_time = '2026-01-01T00:00:00.001'",
        "receive_time > '2026-01-01T00:00:00.000'",
        "receive_time >= '2026-01-01T00:00:00.001'",
        "receive_time < '2026-01-01T00:00:00.001'",
        "receive_time <= '2026-01-01T00:00:00.001'",
        "receive_time BETWEEN '2026-01-01T00:00:08.6' AND '2026-01-01T00:00:08.7'",
        "receive_time > '2026-01-01T00:00:08.6Z'",
        "receive_time < '2026'",
        "receive_time > '2026'",
        "receive_time >= ''",
        "receive_time < x'ff'",
        "receive_time = 5",
        "packet_time = '2026-01-01T00:00:00.001'",
    ] {
        for view in ["{PV}", "{VV}"] {
            compare(
                &reader,
                &format!("SELECT id, receive_time FROM {view} WHERE {filter} ORDER BY id"),
            );
        }
    }
    // The text order and ranges are the table's own: nothing sorted, and
    // the text is a constraint the table takes ("x").
    for (sql, wants) in [
        // Receive time (1), descending (4), with records (16), as text (32).
        (
            "SELECT * FROM packet_view ORDER BY receive_time DESC LIMIT 100",
            "INDEX 53:",
        ),
        (
            "SELECT * FROM packet_view ORDER BY receive_time LIMIT 100",
            "INDEX 49:",
        ),
        // By time (16), packet time (32), descending (64), as text (256).
        (
            "SELECT * FROM value_view ORDER BY packet_time DESC LIMIT 100",
            "INDEX 368:",
        ),
        (
            "SELECT * FROM packet_view WHERE receive_time > '2026-01-01T00:00:08' ORDER BY id",
            "x>",
        ),
        (
            "SELECT * FROM value_view WHERE packet_time <= '2026-01-01T00:00:08' ORDER BY id",
            "yl",
        ),
    ] {
        let steps = plan(&reader, sql);
        assert!(
            !steps.contains("TEMP B-TREE") && steps.contains(wants),
            "{sql}\n{steps}"
        );
    }
}

/// Ranges of time, in several runs: the packets in them gathered from the
/// time orders and handed out in id order, or (as for a range holding more
/// than are gathered) read in id order and tested; either way what the
/// tables gave, and in id order nothing is sorted afterwards.
#[test]
fn ranges_of_time_give_what_the_tables_gave_gathered_or_not() {
    let s = several_runs();
    let t = |ms: i64| T0 + ms * 1_000_000;
    let mut statements = vec![
        format!(
            "SELECT id, receive_ns FROM {{P}} WHERE receive_ns BETWEEN {} AND {} ORDER BY id",
            t(300),
            t(400)
        ),
        format!(
            "SELECT id FROM {{P}} WHERE receive_ns > {} ORDER BY id DESC LIMIT 50",
            t(1500)
        ),
        format!(
            "SELECT COUNT(*), SUM(length) FROM {{P}} WHERE packet_ns < {}",
            t(200)
        ),
        format!(
            "SELECT id FROM {{P}} WHERE receive_ns > {} AND packet_ns < {} ORDER BY id",
            t(100),
            t(900)
        ),
        format!(
            "SELECT id FROM {{P}} WHERE lane_id = 2 AND receive_ns > {} ORDER BY id",
            t(600)
        ),
        format!(
            "SELECT id FROM {{P}} WHERE id BETWEEN 3000 AND 6100 AND receive_ns < {} ORDER BY id",
            t(1200)
        ),
        "SELECT * FROM {PV} WHERE receive_time >= '2026-01-01T01:00:00' ORDER BY id LIMIT 300".into(),
        "SELECT * FROM {PV} WHERE source = 'bench' AND receive_time < '2026-01-01T00:00:00.5' ORDER BY id".into(),
        "SELECT * FROM {VV} WHERE receive_time BETWEEN '2026-01-01T00:00:00.3' AND '2026-01-01T00:00:00.9' ORDER BY id".into(),
        "SELECT * FROM {VV} WHERE field = 'V' AND packet_time > '2026-01-01T01:00:01' ORDER BY id".into(),
        "SELECT COUNT(*), SUM(value) FROM {VV} WHERE receive_time > '2026-01-01T00:00:01'".into(),
        "SELECT * FROM {VV} WHERE apid = 18 AND receive_time > '2026-01-01T00:00:00.5' ORDER BY id".into(),
        "SELECT * FROM {VV} WHERE receive_time > '2030' ORDER BY id".into(),
    ];
    for run in RUNS {
        let root = s.root(run);
        for filter in [
            "receive_time > '2026-01-01T00:00:00.900'",
            "packet_time <= '2026-01-01T01:00:01'",
        ] {
            let filters = [format!("run = '{root}'"), filter.to_string()];
            statements.push(builder("{PV}", &PACKET_COLS, &filters, None));
            statements.push(builder("{VV}", &VALUE_COLS, &filters, None));
        }
    }
    for limit in [None, Some(0), Some(40)] {
        let reader = s.reader();
        if let Some(n) = limit {
            reader.gather_at_most(n);
        }
        for sql in &statements {
            compare(&reader, sql);
            let ours = both(sql).0;
            if ours.contains("ORDER BY id") || ours.contains("order by id") {
                let steps = plan(&reader, &ours);
                assert!(!steps.contains("TEMP B-TREE"), "{ours}\n{steps}");
            }
        }
    }
}

/// Each packet's values looked up one packet at a time, in id order, the
/// other way, in time order and at random, through the window a cursor
/// keeps between lookups: what the tables gave. And a join of values with
/// their packets under a bound the planner cannot see reads the values
/// first and looks each packet up, rather than the packets in time order
/// with a search of the values for each.
#[test]
fn values_looked_up_packet_by_packet_give_what_the_tables_gave() {
    let s = several_runs();
    let reader = s.reader();
    for sql in [
        "SELECT p.id, v.field, v.num, v.text FROM {P} p CROSS JOIN {V} v ON v.packet_id = p.id ORDER BY p.id",
        "SELECT p.id, v.field, v.num FROM {P} p CROSS JOIN {V} v ON v.packet_id = p.id ORDER BY p.id DESC",
        "SELECT p.id, v.field, v.num FROM {P} p CROSS JOIN {V} v ON v.packet_id = p.id ORDER BY p.receive_ns, p.id",
        "SELECT p.id, v.num FROM {P} p CROSS JOIN {V} v ON v.packet_id = p.id AND v.field = 'V' ORDER BY p.packet_ns DESC, p.id",
        "SELECT p.id, v.num FROM {P} p CROSS JOIN {V} v ON v.packet_id = p.id AND v.field = 'ARR[1]' AND v.num > 2 ORDER BY p.id",
        "SELECT p.id, v.num FROM {P} p CROSS JOIN {V} v ON v.packet_id = p.id WHERE p.sum % 7 = 1 ORDER BY p.sum, p.id",
        "SELECT x.id, v.field FROM findings x CROSS JOIN {V} v ON v.packet_id = x.packet_id ORDER BY x.id",
        "SELECT COUNT(*) FROM {V} v JOIN {P} p ON p.id = v.packet_id WHERE p.receive_ns > (SELECT MIN(receive_min) FROM lanes)",
    ] {
        compare(&reader, sql);
    }
    // A store shaped as the wide run is: several files, two values a
    // packet. There a search of the values for each packet costs far more
    // than a lookup of each value's packet.
    let s = Scratch::new();
    let config = format!(
        "{KEPT_CONFIG}\n[[packet]]\napid = 19\nname = \"TWO\"\n  [[packet.field]]\n  name = \"A\"\n  bit_offset = 112\n  bit_length = 16\n  keep = true\n  [[packet.field]]\n  name = \"B\"\n  bit_offset = 128\n  bit_length = 8\n  keep = true\n"
    );
    s.write("w/packetlane.toml", config.as_bytes());
    for host in 0..4u32 {
        let mut log = cosmos4_header(true, "kept", "bench");
        for i in 0..25_000u32 {
            let r = T0 + i64::from(i) * 1_000_000 + i64::from(host);
            log.extend(kept_entry(19, i, r, r - 1_000));
        }
        s.write(&format!("w/host{host}/two.bin"), &log);
    }
    s.ingest("w");
    assert_eq!(
        s.reader()
            .query_user("SELECT COUNT(*) FROM field_values", 1)
            .unwrap()
            .rows[0][0],
        Cell::Int(200_000)
    );
    let reader = s.reader();
    let sql = "SELECT COUNT(*) FROM field_values v JOIN packets p ON p.id = v.packet_id
               WHERE p.receive_ns > (SELECT MIN(receive_min) FROM lanes)";
    let steps = plan(&reader, sql);
    let scans = table_scans(&steps);
    assert!(
        scans.len() == 2 && scans[0].starts_with("SCAN v ") && scans[1].contains("i="),
        "{steps}"
    );
    compare(
        &reader,
        &sql.replace("field_values", "{V}").replace("packets", "{P}"),
    );
}
