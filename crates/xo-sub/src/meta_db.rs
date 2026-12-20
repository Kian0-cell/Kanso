//! Metadata SQLite database (`xo-meta.db`) storing compile versions, rule metadata
//! for `(compile_gen, rule_id)` reverse lookup, override ops, lint issues, and target labels.
//!
//! Strictly confined to `xo-sub` / `xo-cli` / main App sandbox — never enters `xo-router`
//! or iOS App Group shared containers.

use std::path::Path;

use rusqlite::{Connection, params};
use xo_core::{XoError, XoLintIssue};

use crate::compiler::XoCompiledArtifacts;
use crate::merge::XoTrackedOverrideOp;

/// Reverse-lookup metadata row returned by `XoMetaDb::lookup_rule`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XoRuleMetaRow {
    /// Compile generation number.
    pub compile_gen: u64,
    /// Zero-based priority index inside `xo-runtime-{gen}.bin`.
    pub rule_id: u32,
    /// Hex-encoded canonical `XoRuleKey`.
    pub rule_key_hex: String,
    /// Originating named lane.
    pub lane: String,
    /// Canonical uppercase matcher type.
    pub matcher_type: String,
    /// Target policy/group/action label.
    pub target_label: String,
    /// Whether `no-resolve` was set.
    pub no_resolve: bool,
    /// Original normalized source rule line.
    pub raw_text: String,
    /// Optional human note.
    pub note: Option<String>,
}

/// Handle to `xo-meta.db`.
pub struct XoMetaDb {
    conn: Connection,
}

impl XoMetaDb {
    /// Open or create `xo-meta.db` and initialize schema tables idempotently.
    pub fn open(path: &Path) -> Result<Self, XoError> {
        let conn = Connection::open(path).map_err(|e| XoError::MetaDb(e.to_string()))?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<(), XoError> {
        self.conn
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS compile_versions (
                    compile_gen INTEGER PRIMARY KEY,
                    format_version INTEGER NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    binary_bytes INTEGER NOT NULL,
                    low_mem INTEGER NOT NULL,
                    node_count INTEGER NOT NULL,
                    group_count INTEGER NOT NULL,
                    rule_count INTEGER NOT NULL,
                    segment_count INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rule_meta (
                    compile_gen INTEGER NOT NULL,
                    rule_id INTEGER NOT NULL,
                    rule_key_hex TEXT NOT NULL,
                    lane TEXT NOT NULL,
                    matcher_type TEXT NOT NULL,
                    target_label TEXT NOT NULL,
                    no_resolve INTEGER NOT NULL,
                    raw_text TEXT NOT NULL,
                    note TEXT,
                    PRIMARY KEY (compile_gen, rule_id)
                );
                CREATE TABLE IF NOT EXISTS override_ops (
                    compile_gen INTEGER NOT NULL,
                    op_id TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    status_json TEXT NOT NULL,
                    note TEXT,
                    PRIMARY KEY (compile_gen, op_id)
                );
                CREATE TABLE IF NOT EXISTS lint_issues (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    compile_gen INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    code TEXT NOT NULL,
                    message TEXT NOT NULL,
                    rule_id INTEGER,
                    location TEXT
                );
                CREATE TABLE IF NOT EXISTS target_labels (
                    compile_gen INTEGER NOT NULL,
                    target_id INTEGER NOT NULL,
                    label TEXT NOT NULL,
                    PRIMARY KEY (compile_gen, target_id)
                );
                "#,
            )
            .map_err(|e| XoError::MetaDb(e.to_string()))
    }

    /// Persist an entire compile generation atomically inside a single SQLite transaction.
    pub fn record_generation(
        &mut self,
        artifacts: &XoCompiledArtifacts,
        tracked_ops: &[XoTrackedOverrideOp],
        lint_issues: &[XoLintIssue],
    ) -> Result<(), XoError> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| XoError::MetaDb(e.to_string()))?;

        let r = &artifacts.report;
        tx.execute(
            r#"
            INSERT OR REPLACE INTO compile_versions
            (compile_gen, format_version, payload_sha256, binary_bytes, low_mem, node_count, group_count, rule_count, segment_count)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
            params![
                r.compile_gen as i64,
                i64::from(r.format_version),
                r.payload_sha256,
                r.binary_bytes as i64,
                i64::from(r.low_mem),
                r.node_count as i64,
                r.group_count as i64,
                r.rule_count as i64,
                r.segment_count as i64,
            ],
        )
        .map_err(|e| XoError::MetaDb(e.to_string()))?;

        tx.execute(
            "DELETE FROM rule_meta WHERE compile_gen = ?1",
            params![r.compile_gen as i64],
        )
        .map_err(|e| XoError::MetaDb(e.to_string()))?;
        for rm in &artifacts.rule_meta {
            tx.execute(
                r#"
                INSERT INTO rule_meta
                (compile_gen, rule_id, rule_key_hex, lane, matcher_type, target_label, no_resolve, raw_text, note)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                "#,
                params![
                    rm.compile_gen as i64,
                    i64::from(rm.rule_id),
                    rm.rule_key_hex,
                    rm.lane,
                    rm.matcher_type,
                    rm.target_label,
                    i64::from(rm.no_resolve),
                    rm.raw_text,
                    rm.note,
                ],
            )
            .map_err(|e| XoError::MetaDb(e.to_string()))?;
        }

        tx.execute(
            "DELETE FROM target_labels WHERE compile_gen = ?1",
            params![r.compile_gen as i64],
        )
        .map_err(|e| XoError::MetaDb(e.to_string()))?;
        for (tid, label) in &artifacts.target_labels {
            tx.execute(
                "INSERT INTO target_labels (compile_gen, target_id, label) VALUES (?1, ?2, ?3)",
                params![r.compile_gen as i64, i64::from(*tid), label],
            )
            .map_err(|e| XoError::MetaDb(e.to_string()))?;
        }

        tx.execute(
            "DELETE FROM override_ops WHERE compile_gen = ?1",
            params![r.compile_gen as i64],
        )
        .map_err(|e| XoError::MetaDb(e.to_string()))?;
        for op in tracked_ops {
            let status_json = serde_json::to_string(&op.status)
                .map_err(|e| XoError::MetaDb(format!("status serialize: {e}")))?;
            tx.execute(
                r#"
                INSERT INTO override_ops
                (compile_gen, op_id, layer, enabled, status_json, note)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
                params![
                    r.compile_gen as i64,
                    op.op.id,
                    format!("{:?}", op.op.layer),
                    i64::from(op.op.enabled),
                    status_json,
                    op.op.note,
                ],
            )
            .map_err(|e| XoError::MetaDb(e.to_string()))?;
        }

        tx.execute(
            "DELETE FROM lint_issues WHERE compile_gen = ?1",
            params![r.compile_gen as i64],
        )
        .map_err(|e| XoError::MetaDb(e.to_string()))?;
        for issue in lint_issues {
            tx.execute(
                r#"
                INSERT INTO lint_issues
                (compile_gen, severity, code, message, rule_id, location)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                "#,
                params![
                    r.compile_gen as i64,
                    format!("{:?}", issue.severity),
                    issue.code,
                    issue.message,
                    issue.rule_id.map(i64::from),
                    issue.location,
                ],
            )
            .map_err(|e| XoError::MetaDb(e.to_string()))?;
        }

        tx.commit().map_err(|e| XoError::MetaDb(e.to_string()))
    }

    /// Reverse-lookup a rule's metadata by `(compile_gen, rule_id)`.
    pub fn lookup_rule(
        &self,
        compile_gen: u64,
        rule_id: u32,
    ) -> Result<Option<XoRuleMetaRow>, XoError> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT compile_gen, rule_id, rule_key_hex, lane, matcher_type, target_label, no_resolve, raw_text, note
                FROM rule_meta
                WHERE compile_gen = ?1 AND rule_id = ?2
                "#,
            )
            .map_err(|e| XoError::MetaDb(e.to_string()))?;
        let mut rows = stmt
            .query(params![compile_gen as i64, i64::from(rule_id)])
            .map_err(|e| XoError::MetaDb(e.to_string()))?;
        if let Some(row) = rows.next().map_err(|e| XoError::MetaDb(e.to_string()))? {
            let gen_i: i64 = row.get(0).map_err(|e| XoError::MetaDb(e.to_string()))?;
            let rid_i: i64 = row.get(1).map_err(|e| XoError::MetaDb(e.to_string()))?;
            let no_res_i: i64 = row.get(6).map_err(|e| XoError::MetaDb(e.to_string()))?;
            Ok(Some(XoRuleMetaRow {
                compile_gen: gen_i as u64,
                rule_id: rid_i as u32,
                rule_key_hex: row.get(2).map_err(|e| XoError::MetaDb(e.to_string()))?,
                lane: row.get(3).map_err(|e| XoError::MetaDb(e.to_string()))?,
                matcher_type: row.get(4).map_err(|e| XoError::MetaDb(e.to_string()))?,
                target_label: row.get(5).map_err(|e| XoError::MetaDb(e.to_string()))?,
                no_resolve: no_res_i != 0,
                raw_text: row.get(7).map_err(|e| XoError::MetaDb(e.to_string()))?,
                note: row.get(8).map_err(|e| XoError::MetaDb(e.to_string()))?,
            }))
        } else {
            Ok(None)
        }
    }

    /// Look up the human-readable target label for `(compile_gen, target_id)`.
    pub fn lookup_target_label(
        &self,
        compile_gen: u64,
        target_id: u32,
    ) -> Result<Option<String>, XoError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT label FROM target_labels WHERE compile_gen = ?1 AND target_id = ?2",
            )
            .map_err(|e| XoError::MetaDb(e.to_string()))?;
        let mut rows = stmt
            .query(params![compile_gen as i64, i64::from(target_id)])
            .map_err(|e| XoError::MetaDb(e.to_string()))?;
        if let Some(row) = rows.next().map_err(|e| XoError::MetaDb(e.to_string()))? {
            let label: String = row.get(0).map_err(|e| XoError::MetaDb(e.to_string()))?;
            Ok(Some(label))
        } else {
            Ok(None)
        }
    }
}
