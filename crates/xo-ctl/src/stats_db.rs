//! Private `xo-stats.db` (`rusqlite 0.44.0`, WAL mode) with idempotent
//! `(boot_id, batch_seq)` batch consumption, hourly (30-90d) & daily (365d)
//! rollups, and `Top-K + 其他` ranking queries.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use xo_core::XoError;
use xo_ipc::XoStatBatch;

/// Query time window for rankings and period-over-period deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XoTimeWindow {
    /// Last 24 hours.
    Day,
    /// Last 7 days.
    Week,
    /// Last 30 days.
    Month,
}

/// Ranking grouping dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XoStatsDimension {
    /// eTLD+1 or domain host.
    Domain,
    /// Originating executable name (Windows only; empty on iOS).
    Process,
    /// Outbound node key.
    Node,
    /// Policy group key.
    Group,
    /// Action label (`DIRECT`/`PROXY`/`REJECT`/`REWRITE`).
    Action,
}

/// Single row returned by a `Top-K + 其他` ranking query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoStatsRankEntry {
    /// Dimension key (or `"其他"` for the folded tail).
    pub key: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub conn_count: u64,
    pub blocked_count: u64,
}

/// Structured ranking report with period-over-period totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoStatsReport {
    pub window: XoTimeWindow,
    pub dimension: XoStatsDimension,
    pub supports_process_stats: bool,
    pub current_total_bytes: u64,
    pub previous_total_bytes: u64,
    pub entries: Vec<XoStatsRankEntry>,
}

/// Handle to the private `xo-stats.db`.
pub struct XoStatsDb {
    conn: Connection,
}

impl XoStatsDb {
    /// Open or create `xo-stats.db` with `WAL`, `foreign_keys=ON`, and `busy_timeout=5000ms`.
    pub fn open(path: &Path) -> Result<Self, XoError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path).map_err(|e| XoError::StatsDb(e.to_string()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| XoError::StatsDb(e.to_string()))?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<(), XoError> {
        self.conn
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS consumed_batches (
                    boot_id INTEGER NOT NULL,
                    batch_seq INTEGER NOT NULL,
                    consumed_at INTEGER NOT NULL,
                    row_count INTEGER NOT NULL,
                    PRIMARY KEY (boot_id, batch_seq)
                );
                CREATE TABLE IF NOT EXISTS traffic_hourly (
                    hour_bucket INTEGER NOT NULL,
                    net_type INTEGER NOT NULL,
                    domain_key TEXT NOT NULL,
                    process_name TEXT NOT NULL,
                    node_key TEXT NOT NULL,
                    group_key TEXT NOT NULL,
                    action INTEGER NOT NULL,
                    bytes_up INTEGER NOT NULL,
                    bytes_down INTEGER NOT NULL,
                    conn_count INTEGER NOT NULL,
                    blocked_count INTEGER NOT NULL,
                    rewritten_count INTEGER NOT NULL,
                    PRIMARY KEY (hour_bucket, net_type, domain_key, process_name, node_key, group_key, action)
                );
                CREATE TABLE IF NOT EXISTS traffic_daily (
                    day_bucket INTEGER NOT NULL,
                    net_type INTEGER NOT NULL,
                    domain_key TEXT NOT NULL,
                    process_name TEXT NOT NULL,
                    node_key TEXT NOT NULL,
                    group_key TEXT NOT NULL,
                    action INTEGER NOT NULL,
                    bytes_up INTEGER NOT NULL,
                    bytes_down INTEGER NOT NULL,
                    conn_count INTEGER NOT NULL,
                    blocked_count INTEGER NOT NULL,
                    rewritten_count INTEGER NOT NULL,
                    PRIMARY KEY (day_bucket, net_type, domain_key, process_name, node_key, group_key, action)
                );
                "#,
            )
            .map_err(|e| XoError::StatsDb(e.to_string()))
    }

    /// Idempotently consume a validated `XoStatBatch` inside a single SQLite transaction.
    ///
    /// Returns `Ok(true)` if newly ingested, or `Ok(false)` if `(boot_id, batch_seq)` was
    /// already recorded (safe re-scan after crash between commit and file delete).
    pub fn consume_batch_idempotent(&mut self, batch: &XoStatBatch) -> Result<bool, XoError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let tx = self
            .conn
            .transaction()
            .map_err(|e| XoError::StatsDb(e.to_string()))?;

        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO consumed_batches (boot_id, batch_seq, consumed_at, row_count) VALUES (?1, ?2, ?3, ?4)",
                params![
                    batch.boot_id as i64,
                    batch.batch_seq as i64,
                    now,
                    batch.rows.len() as i64
                ],
            )
            .map_err(|e| XoError::StatsDb(e.to_string()))?;

        if inserted == 0 {
            tx.commit().map_err(|e| XoError::StatsDb(e.to_string()))?;
            return Ok(false);
        }

        for row in &batch.rows {
            // Normalize Option<String> to empty string so SQLite PRIMARY KEY deduplicates reliably.
            let proc_key = row.process_name.as_deref().unwrap_or("");
            let day_bucket = row.hour_bucket.div_euclid(24);
            tx.execute(
                r#"
                INSERT INTO traffic_hourly (
                    hour_bucket, net_type, domain_key, process_name, node_key, group_key, action,
                    bytes_up, bytes_down, conn_count, blocked_count, rewritten_count
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(hour_bucket, net_type, domain_key, process_name, node_key, group_key, action)
                DO UPDATE SET
                    bytes_up = bytes_up + excluded.bytes_up,
                    bytes_down = bytes_down + excluded.bytes_down,
                    conn_count = conn_count + excluded.conn_count,
                    blocked_count = blocked_count + excluded.blocked_count,
                    rewritten_count = rewritten_count + excluded.rewritten_count
                "#,
                params![
                    row.hour_bucket,
                    i64::from(row.net_type),
                    row.domain_key,
                    proc_key,
                    row.node_key,
                    row.group_key,
                    i64::from(row.action),
                    row.bytes_up as i64,
                    row.bytes_down as i64,
                    row.conn_count as i64,
                    row.blocked_count as i64,
                    row.rewritten_count as i64,
                ],
            )
            .map_err(|e| XoError::StatsDb(e.to_string()))?;

            tx.execute(
                r#"
                INSERT INTO traffic_daily (
                    day_bucket, net_type, domain_key, process_name, node_key, group_key, action,
                    bytes_up, bytes_down, conn_count, blocked_count, rewritten_count
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(day_bucket, net_type, domain_key, process_name, node_key, group_key, action)
                DO UPDATE SET
                    bytes_up = bytes_up + excluded.bytes_up,
                    bytes_down = bytes_down + excluded.bytes_down,
                    conn_count = conn_count + excluded.conn_count,
                    blocked_count = blocked_count + excluded.blocked_count,
                    rewritten_count = rewritten_count + excluded.rewritten_count
                "#,
                params![
                    day_bucket,
                    i64::from(row.net_type),
                    row.domain_key,
                    proc_key,
                    row.node_key,
                    row.group_key,
                    i64::from(row.action),
                    row.bytes_up as i64,
                    row.bytes_down as i64,
                    row.conn_count as i64,
                    row.blocked_count as i64,
                    row.rewritten_count as i64,
                ],
            )
            .map_err(|e| XoError::StatsDb(e.to_string()))?;
        }

        tx.commit().map_err(|e| XoError::StatsDb(e.to_string()))?;
        Ok(true)
    }

    /// Query `Top-K + 其他` ranking across `window` ending at `now_hour_bucket`.
    pub fn query_top_k(
        &self,
        window: XoTimeWindow,
        dimension: XoStatsDimension,
        top_k: usize,
        now_hour_bucket: i64,
    ) -> Result<XoStatsReport, XoError> {
        let supports_process_stats = cfg!(windows);
        let span_hours = match window {
            XoTimeWindow::Day => 24i64,
            XoTimeWindow::Week => 24 * 7,
            XoTimeWindow::Month => 24 * 30,
        };
        let cur_start = now_hour_bucket.saturating_sub(span_hours - 1);
        let prev_start = cur_start.saturating_sub(span_hours);
        let prev_end = cur_start.saturating_sub(1);

        let col = match dimension {
            XoStatsDimension::Domain => "domain_key",
            XoStatsDimension::Process => "process_name",
            XoStatsDimension::Node => "node_key",
            XoStatsDimension::Group => "group_key",
            XoStatsDimension::Action => "CAST(action AS TEXT)",
        };

        let sql = format!(
            "SELECT {col}, SUM(bytes_up), SUM(bytes_down), SUM(conn_count), SUM(blocked_count) \
             FROM traffic_hourly WHERE hour_bucket BETWEEN ?1 AND ?2 \
             GROUP BY {col} ORDER BY (SUM(bytes_up) + SUM(bytes_down)) DESC"
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| XoError::StatsDb(e.to_string()))?;
        let rows = stmt
            .query_map(params![cur_start, now_hour_bucket], |r| {
                Ok(XoStatsRankEntry {
                    key: r.get::<_, String>(0)?,
                    bytes_up: r.get::<_, i64>(1)?.max(0) as u64,
                    bytes_down: r.get::<_, i64>(2)?.max(0) as u64,
                    conn_count: r.get::<_, i64>(3)?.max(0) as u64,
                    blocked_count: r.get::<_, i64>(4)?.max(0) as u64,
                })
            })
            .map_err(|e| XoError::StatsDb(e.to_string()))?;

        let mut all = Vec::new();
        for item in rows {
            all.push(item.map_err(|e| XoError::StatsDb(e.to_string()))?);
        }

        let current_total_bytes: u64 = all
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.bytes_up).saturating_add(e.bytes_down));

        let k = top_k.max(1);
        let mut entries = Vec::new();
        let mut other = XoStatsRankEntry {
            key: "其他".into(),
            bytes_up: 0,
            bytes_down: 0,
            conn_count: 0,
            blocked_count: 0,
        };
        for (idx, item) in all.into_iter().enumerate() {
            if idx < k {
                entries.push(item);
            } else {
                other.bytes_up = other.bytes_up.saturating_add(item.bytes_up);
                other.bytes_down = other.bytes_down.saturating_add(item.bytes_down);
                other.conn_count = other.conn_count.saturating_add(item.conn_count);
                other.blocked_count = other.blocked_count.saturating_add(item.blocked_count);
            }
        }
        if other.bytes_up > 0 || other.bytes_down > 0 || other.conn_count > 0 {
            entries.push(other);
        }

        let prev_total: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(bytes_up + bytes_down), 0) FROM traffic_hourly WHERE hour_bucket BETWEEN ?1 AND ?2",
                params![prev_start, prev_end],
                |r| r.get(0),
            )
            .map_err(|e| XoError::StatsDb(e.to_string()))?;

        Ok(XoStatsReport {
            window,
            dimension,
            supports_process_stats,
            current_total_bytes,
            previous_total_bytes: prev_total.max(0) as u64,
            entries,
        })
    }

    /// Prune expired hourly (`retain_days_hourly`, default 30-90) and daily (`retain_days_daily`, default 365) rows.
    pub fn prune_old_buckets(
        &self,
        now_hour_bucket: i64,
        retain_days_hourly: i64,
        retain_days_daily: i64,
    ) -> Result<(usize, usize), XoError> {
        let min_hour = now_hour_bucket.saturating_sub(retain_days_hourly.max(1).saturating_mul(24));
        let now_day = now_hour_bucket.div_euclid(24);
        let min_day = now_day.saturating_sub(retain_days_daily.max(1));

        let del_h = self
            .conn
            .execute("DELETE FROM traffic_hourly WHERE hour_bucket < ?1", params![min_hour])
            .map_err(|e| XoError::StatsDb(e.to_string()))?;
        let del_d = self
            .conn
            .execute("DELETE FROM traffic_daily WHERE day_bucket < ?1", params![min_day])
            .map_err(|e| XoError::StatsDb(e.to_string()))?;
        Ok((del_h, del_d))
    }
}
