//! Pure parsers for /proc data collected inside guests. Fully unit tested.

use crate::errors::{AuralixError, Result};

/// CPU totals sampled from /proc/stat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuSample {
    /// Total jiffies across all states.
    pub total: u64,
    /// Idle jiffies.
    pub idle: u64,
}

/// Parse the first `cpu ` aggregate line of /proc/stat.
pub fn parse_proc_stat(text: &str) -> Result<CpuSample> {
    let line = text
        .lines()
        .find(|l| l.starts_with("cpu "))
        .ok_or_else(|| AuralixError::runtime("no cpu line in /proc/stat"))?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if nums.is_empty() {
        return Err(AuralixError::runtime("empty cpu line"));
    }
    let total: u64 = nums.iter().sum();
    // idle (index 3) + iowait (index 4) count as idle for load purposes.
    let idle = nums.get(3).copied().unwrap_or(0) + nums.get(4).copied().unwrap_or(0);
    Ok(CpuSample { total, idle })
}

/// Derive CPU percentage between two samples.
pub fn cpu_pct(before: CpuSample, after: CpuSample) -> f64 {
    let d_total = after.total.saturating_sub(before.total);
    let d_idle = after.idle.saturating_sub(before.idle);
    if d_total == 0 {
        return 0.0;
    }
    let busy = d_total.saturating_sub(d_idle);
    ((busy as f64 / d_total as f64) * 100.0).clamp(0.0, 100.0)
}

/// Memory usage derived from /proc/meminfo (values in KiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemInfo {
    /// Total memory KiB.
    pub total_kib: u64,
    /// Available memory KiB.
    pub available_kib: u64,
}

/// Parse /proc/meminfo.
pub fn parse_meminfo(text: &str) -> Result<MemInfo> {
    let mut info = MemInfo::default();
    for line in text.lines() {
        let (key, val) = split_kv(line);
        match key {
            "MemTotal" => info.total_kib = val,
            "MemAvailable" => info.available_kib = val,
            _ => {}
        }
    }
    if info.total_kib == 0 {
        return Err(AuralixError::runtime("no MemTotal in /proc/meminfo"));
    }
    Ok(info)
}

impl MemInfo {
    /// Usage percentage.
    pub fn used_pct(&self) -> f64 {
        if self.total_kib == 0 {
            return 100.0;
        }
        let used = self.total_kib.saturating_sub(self.available_kib);
        ((used as f64 / self.total_kib as f64) * 100.0).clamp(0.0, 100.0)
    }
}

/// Disk usage from `df -P /` output (posix columns).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiskInfo {
    /// Total KiB.
    pub total_kib: u64,
    /// Used KiB.
    pub used_kib: u64,
}

/// Parse `df -P /` output (header + one data line).
pub fn parse_df(text: &str) -> Result<DiskInfo> {
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            if let (Ok(total), Ok(used)) = (cols[1].parse::<u64>(), cols[2].parse::<u64>()) {
                if cols[5] == "/" || cols.len() == 6 {
                    return Ok(DiskInfo {
                        total_kib: total,
                        used_kib: used,
                    });
                }
            }
        }
    }
    Err(AuralixError::runtime("could not parse df output"))
}

impl DiskInfo {
    /// Usage percentage.
    pub fn used_pct(&self) -> f64 {
        if self.total_kib == 0 {
            return 100.0;
        }
        ((self.used_kib as f64 / self.total_kib as f64) * 100.0).clamp(0.0, 100.0)
    }
}

/// Uptime seconds from /proc/uptime.
pub fn parse_uptime(text: &str) -> Result<i64> {
    let first = text
        .split_whitespace()
        .next()
        .ok_or_else(|| AuralixError::runtime("empty /proc/uptime"))?;
    let secs: f64 = first
        .parse()
        .map_err(|_| AuralixError::runtime("bad /proc/uptime"))?;
    Ok(secs as i64)
}

/// Network counters from /proc/net/dev (name -> (rx, tx) bytes).
pub fn parse_net_dev(text: &str) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for line in text.lines().skip(2) {
        let (iface, rest) = match line.split_once(':') {
            Some(v) => v,
            None => continue,
        };
        let iface = iface.trim().to_string();
        if iface == "lo" {
            continue;
        }
        let nums: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|v| v.parse::<u64>().ok())
            .collect();
        if nums.len() >= 9 {
            out.push((iface, nums[0], nums[8]));
        }
    }
    out
}

/// Section markers emitted by the single-exec metrics script in
/// `lxd_like` (see `METRICS_SCRIPT`). Keeping the markers here makes the
/// bundle format a pure, testable contract.
pub const MARKER_STAT1: &str = "__AUR_STAT1__";
pub const MARKER_NET1: &str = "__AUR_NET1__";
pub const MARKER_MEM: &str = "__AUR_MEM__";
pub const MARKER_DF: &str = "__AUR_DF__";
pub const MARKER_UP: &str = "__AUR_UP__";
pub const MARKER_STAT2: &str = "__AUR_STAT2__";
pub const MARKER_NET2: &str = "__AUR_NET2__";

/// One fully-parsed metrics bundle from a single guest exec.
#[derive(Debug, Clone, Copy)]
pub struct MetricsBundle {
    /// First CPU sample.
    pub stat1: CpuSample,
    /// Second CPU sample (after the in-guest sampling pause).
    pub stat2: CpuSample,
    /// Memory info.
    pub meminfo: MemInfo,
    /// Root disk info.
    pub disk: DiskInfo,
    /// Uptime seconds (0 when unparsable).
    pub uptime_s: i64,
    /// Network counters (rx, tx bytes, loopback excluded) — first sample.
    pub net1: (u64, u64),
    /// Network counters — second sample.
    pub net2: (u64, u64),
}

/// Extract the text between `start` marker line and the next marker line
/// (or end of text when `end` is `None`).
fn section<'a>(text: &'a str, start: &str, end: Option<&str>) -> Option<&'a str> {
    let start_at = text.find(start)? + start.len();
    let rest = &text[start_at..];
    let body = match end {
        Some(end) => {
            let end_at = rest.find(end)?;
            &rest[..end_at]
        }
        None => rest,
    };
    Some(body.trim())
}

fn net_sums(text: &str) -> (u64, u64) {
    let ifaces = parse_net_dev(text);
    (
        ifaces.iter().map(|i| i.1).sum(),
        ifaces.iter().map(|i| i.2).sum(),
    )
}

/// Parse a whole single-exec metrics bundle. Missing sections are errors
/// for stat/mem/df (callers fall back to stored values); uptime/network
/// degrade to zero.
pub fn parse_metrics_bundle(text: &str) -> Result<MetricsBundle> {
    let stat1_text = section(text, MARKER_STAT1, Some(MARKER_NET1))
        .ok_or_else(|| AuralixError::runtime("metrics bundle missing STAT1 section"))?;
    let net1_text = section(text, MARKER_NET1, Some(MARKER_MEM))
        .ok_or_else(|| AuralixError::runtime("metrics bundle missing NET1 section"))?;
    let mem_text = section(text, MARKER_MEM, Some(MARKER_DF))
        .ok_or_else(|| AuralixError::runtime("metrics bundle missing MEM section"))?;
    let df_text = section(text, MARKER_DF, Some(MARKER_UP))
        .ok_or_else(|| AuralixError::runtime("metrics bundle missing DF section"))?;
    let stat2_text = section(text, MARKER_STAT2, Some(MARKER_NET2))
        .ok_or_else(|| AuralixError::runtime("metrics bundle missing STAT2 section"))?;
    let net2_text = section(text, MARKER_NET2, None).unwrap_or("");
    // Uptime sits between MARKER_UP and MARKER_STAT2; tolerate its absence.
    let up_text = section(text, MARKER_UP, Some(MARKER_STAT2)).unwrap_or("");
    Ok(MetricsBundle {
        stat1: parse_proc_stat(stat1_text)?,
        stat2: parse_proc_stat(stat2_text)?,
        meminfo: parse_meminfo(mem_text)?,
        disk: parse_df(df_text)?,
        uptime_s: parse_uptime(up_text).unwrap_or(0),
        net1: net_sums(net1_text),
        net2: net_sums(net2_text),
    })
}

fn split_kv(line: &str) -> (&str, u64) {
    let mut parts = line.split(':');
    let key = parts.next().unwrap_or("").trim();
    let val = parts
        .next()
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("0")
        .parse::<u64>()
        .unwrap_or(0);
    (key, val)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT1: &str = "cpu  100 0 20 800 0 0 0 0 0 0\ncpu0 100 0 20 800 0 0 0 0 0 0\n";
    const STAT2: &str = "cpu  150 0 25 900 0 0 0 0 0 0\ncpu0 150 0 25 900 0 0 0 0 0 0\n";

    #[test]
    fn cpu_math() {
        let s1 = parse_proc_stat(STAT1).unwrap();
        let s2 = parse_proc_stat(STAT2).unwrap();
        assert_eq!(s1.total, 920);
        assert_eq!(s1.idle, 800);
        let pct = cpu_pct(s1, s2);
        // busy delta 55 of total delta 155
        assert!((pct - 35.48).abs() < 0.5, "pct={pct}");
    }

    #[test]
    fn meminfo_math() {
        let text =
            "MemTotal:        2000000 kB\nMemAvailable:     500000 kB\nBuffers:          100 kB\n";
        let info = parse_meminfo(text).unwrap();
        assert_eq!(info.total_kib, 2_000_000);
        assert_eq!(info.available_kib, 500_000);
        assert_eq!(info.used_pct(), 75.0);
    }

    #[test]
    fn df_math() {
        let text = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/root 1000000 400000 600000 40% /\n";
        let info = parse_df(text).unwrap();
        assert_eq!(info.used_pct(), 40.0);
    }

    #[test]
    fn uptime_math() {
        assert_eq!(parse_uptime("12345.67 0.00").unwrap(), 12345);
    }

    #[test]
    fn metrics_bundle_parses_all_sections() {
        let text = format!(
            "{MARKER_STAT1}\n{STAT1}{MARKER_NET1}\nInter-|hdr\n face|hdr\n eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n{MARKER_MEM}\nMemTotal: 2000000 kB\nMemAvailable: 500000 kB\n{MARKER_DF}\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/root 1000000 400000 600000 40% /\n{MARKER_UP}\n999.5 1.0\n{MARKER_STAT2}\n{STAT2}{MARKER_NET2}\nInter-|hdr\n face|hdr\n eth0: 1500 0 0 0 0 0 0 0 2600 0 0 0 0 0 0 0\n"
        );
        let b = parse_metrics_bundle(&text).unwrap();
        assert_eq!(b.stat1.total, 920);
        assert_eq!(b.stat2.total, 1075);
        assert_eq!(b.meminfo.used_pct(), 75.0);
        assert_eq!(b.disk.used_pct(), 40.0);
        assert_eq!(b.uptime_s, 999);
        assert_eq!(b.net1, (1000, 2000));
        assert_eq!(b.net2, (1500, 2600));
        // Missing sections are an error, not silently zero metrics.
        assert!(parse_metrics_bundle("nothing here").is_err());
    }

    #[test]
    fn net_dev_math() {
        let text = "Inter-|   Receive\n face |bytes packets ...\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n    lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n";
        let ifs = parse_net_dev(text);
        assert_eq!(ifs.len(), 1);
        assert_eq!(ifs[0].0, "eth0");
        assert_eq!(ifs[0].1, 1000);
        assert_eq!(ifs[0].2, 2000);
    }
}
