//! `collect_diagnostics`: READ-ONLY host diagnostics. Std-only, zero crates.
//!
//! Input `{ "sections": [string]? }`. Section enum (default all):
//! `disk`, `smart`, `failed_services`, `orphan_packages`, `pacnew`, `audit`,
//! `journal_errors`, `trim`, `zram`, `load`. Unknown section -> `-32602`.
//!
//! Per-section output `{ ok, error?, exit?, data }`; one section failing
//! NEVER fails the whole call. Output `{ <section>: {...} }`.
//!
//! ## READ-ONLY guarantee
//! Only query commands are executed: `df`, `findmnt`, `lsblk`, `smartctl -a`,
//! `nvme smart-log`, `systemctl is-*`, `systemctl list-units`, `pacman -Qdtq`,
//! `pacdiff -o`, `arch-audit`, `journalctl`, `zramctl` (read), `swapon --show`,
//! `nproc`, `uptime`. No installs, no writes, no `fstrim`, no mutation, no
//! network. `LC_ALL=C` forced for child commands. ANSI stripped; outputs
//! bounded (`MAX_OUTPUT_CHARS`, per-string cap, bounded stderr snippet,
//! journal line cap `JOURNAL_MAX_LINES` + `truncated`).
//!
//! ## Runtime tool detection
//! Tools are detected at runtime via `PATH` (+ `/usr/bin` for `arch-audit`).
//! Missing tool -> `ok:false`, `error:"<tool> not installed"`
//! (`smartctl` -> `"smartmontools not installed"`). Sections needing root
//! degrade to `ok:false` (nonzero `exit`, stderr snippet), never crash.
//!
//! ## Pure helpers (no exec, no I/O in `parse_*`/`ansi_strip`/`bound`)
//! `parse_df`, `parse_loadavg`, `parse_meminfo`, `parse_pacman_orphan`,
//! `parse_systemctl_failed`, `parse_zramctl`, `ansi_strip`, `bound`.
//! `scan_pacnew` is read-only filesystem scan (no exec).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::Value;

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

/// Global output bound (chars), matching repo `maxOutputChars`.
pub const MAX_OUTPUT_CHARS: usize = 20000;
/// Per-string cap inside `data`.
pub const STRING_CAP: usize = 4000;
/// Bounded stderr snippet per command.
pub const STDERR_SNIPPET_CHARS: usize = 500;
/// `journal_errors`: last N lines kept + `truncated` flag.
pub const JOURNAL_MAX_LINES: usize = 200;
/// `pacnew` scan: cap emitted file list.
pub const PACNEW_MAX_FILES: usize = 1000;

/// All section names, canonical order.
pub const SECTIONS: [&str; 10] = [
    "disk",
    "smart",
    "failed_services",
    "orphan_packages",
    "pacnew",
    "audit",
    "journal_errors",
    "trim",
    "zram",
    "load",
];

// ---------------------------------------------------------------------------
// Registry entry
// ---------------------------------------------------------------------------

/// MCP behavior hints (mirrors `crate::tools::Annotations`; self-contained so
/// this module compiles standalone in tests).
#[derive(Clone, Debug)]
pub struct Annotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

/// `(name, desc, input_schema, output_schema, annotations)`.
pub fn registry_entry() -> (&'static str, &'static str, Value, Value, Annotations) {
    let section_schema = Value::obj(vec![
        ("type", Value::string("string")),
        (
            "enum",
            Value::arr(SECTIONS.iter().map(|s| Value::string(s)).collect()),
        ),
    ]);
    let input_schema = Value::obj(vec![
        ("type", Value::string("object")),
        (
            "properties",
            Value::obj(vec![(
                "sections",
                Value::obj(vec![
                    ("type", Value::string("array")),
                    ("items", section_schema),
                    (
                        "description",
                        Value::string("Sections to collect; default all. Unknown -> -32602."),
                    ),
                ]),
            )]),
        ),
        ("additionalProperties", Value::boolean(false)),
    ]);
    let output_schema = Value::obj(vec![
        ("type", Value::string("object")),
        (
            "description",
            Value::string(
                "{ <section>: { ok, error?, exit?, data } }; one section never fails the call",
            ),
        ),
        (
            "additionalProperties",
            Value::obj(vec![
                ("type", Value::string("object")),
                (
                    "properties",
                    Value::obj(vec![
                        ("ok", Value::obj(vec![("type", Value::string("boolean"))])),
                        ("error", Value::obj(vec![("type", Value::string("string"))])),
                        (
                            "exit",
                            Value::obj(vec![(
                                "type",
                                Value::arr(vec![Value::string("integer"), Value::string("null")]),
                            )]),
                        ),
                        ("data", Value::obj(vec![])),
                    ]),
                ),
                (
                    "required",
                    Value::arr(vec![Value::string("ok"), Value::string("data")]),
                ),
            ]),
        ),
    ]);
    (
        "collect_diagnostics",
        "READ-ONLY host diagnostics: disk, SMART, failed services, orphan packages, pacnew, audit, journal errors, trim, zram, load. Per-section ok; missing tools/root degrade.",
        input_schema,
        output_schema,
        Annotations {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        },
    )
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub fn handle(params: &crate::json::Value) -> Result<crate::json::Value, crate::rpc::RpcError> {
    let selected = parse_sections(params)?;
    let mut out: Vec<(String, Value)> = Vec::with_capacity(selected.len());
    for name in selected {
        // One section failing never aborts the rest.
        let body = run_section(&name);
        out.push((name, body));
    }
    let mut result = Value::Object(out);
    // Global output bound: shrink arrays, never emit partial JSON.
    enforce_max_output(&mut result);
    Ok(result)
}

// ---------------------------------------------------------------------------
// maxOutputChars: shrink arrays (set `truncated:true`), then cap strings,
// then a valid marker; never emit partial JSON.
// (Mirrors repo `tools::enforce_max_output`; duplicated so this module is
// standalone-testable without `crate::tools`.)
// ---------------------------------------------------------------------------

/// Per-string cap applied once array shrinking is exhausted.
const MAX_STRING_CHARS: usize = 4096;
/// Lower bound for the halving cap; below this the marker fallback wins.
const MIN_STRING_CHARS: usize = 64;

fn serialized_len(value: &Value) -> usize {
    crate::json::to_string(value).chars().count()
}

fn enforce_max_output(payload: &mut Value) {
    let mut guard = 0;
    while serialized_len(payload) > MAX_OUTPUT_CHARS && guard < 100 {
        guard += 1;
        let target = largest_array_len(payload);
        if target == 0 {
            break;
        }
        truncate_array_with_len(payload, target, target / 2);
        if let Value::Object(pairs) = payload {
            set_truncated(pairs);
        }
    }
    // Arrays are exhausted: cap string values, halving toward 64 while the
    // payload is still over budget.
    let mut cap = MAX_STRING_CHARS;
    let mut strings_shortened = false;
    while serialized_len(payload) > MAX_OUTPUT_CHARS {
        strings_shortened |= cap_strings(payload, cap);
        if cap <= MIN_STRING_CHARS || serialized_len(payload) <= MAX_OUTPUT_CHARS {
            break;
        }
        cap /= 2;
    }
    if strings_shortened && let Value::Object(pairs) = payload {
        set_truncated(pairs);
    }
    // Last resort: a small, valid JSON marker (never partial output).
    if serialized_len(payload) > MAX_OUTPUT_CHARS {
        *payload = Value::obj(vec![
            ("truncated", Value::boolean(true)),
            ("reason", Value::string("maxOutputChars")),
            ("maxOutputChars", Value::number(MAX_OUTPUT_CHARS as i64)),
        ]);
    }
}

/// Truncate every string VALUE (never object keys) to at most `cap` chars.
/// Returns whether anything was shortened.
fn cap_strings(value: &mut Value, cap: usize) -> bool {
    let mut shortened = false;
    match value {
        Value::String(s) => {
            if s.chars().count() > cap {
                *s = s.chars().take(cap).collect();
                shortened = true;
            }
        }
        Value::Array(items) => {
            for item in items {
                shortened |= cap_strings(item, cap);
            }
        }
        Value::Object(pairs) => {
            for (_, item) in pairs {
                shortened |= cap_strings(item, cap);
            }
        }
        _ => {}
    }
    shortened
}

fn set_truncated(pairs: &mut Vec<(String, Value)>) {
    if let Some(entry) = pairs.iter_mut().find(|(k, _)| k == "truncated") {
        entry.1 = Value::boolean(true);
    } else {
        pairs.push(("truncated".to_string(), Value::boolean(true)));
    }
}

fn largest_array_len(value: &Value) -> usize {
    match value {
        Value::Array(items) => items
            .len()
            .max(items.iter().map(largest_array_len).max().unwrap_or(0)),
        Value::Object(pairs) => pairs
            .iter()
            .map(|(_, v)| largest_array_len(v))
            .max()
            .unwrap_or(0),
        _ => 0,
    }
}

fn truncate_array_with_len(value: &mut Value, target_len: usize, keep: usize) -> bool {
    match value {
        Value::Array(items) => {
            if items.len() == target_len && items.len() > keep {
                items.truncate(keep);
                return true;
            }
            items
                .iter_mut()
                .any(|item| truncate_array_with_len(item, target_len, keep))
        }
        Value::Object(pairs) => pairs
            .iter_mut()
            .any(|(_, v)| truncate_array_with_len(v, target_len, keep)),
        _ => false,
    }
}

fn parse_sections(params: &crate::json::Value) -> Result<Vec<String>, crate::rpc::RpcError> {
    match params.get("sections") {
        None | Some(Value::Null) => Ok(SECTIONS.iter().map(|s| s.to_string()).collect()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let name = item.as_str().ok_or_else(|| {
                    crate::rpc::RpcError::invalid_params(
                        "sections entries must be strings".to_string(),
                    )
                })?;
                if !SECTIONS.contains(&name) {
                    return Err(crate::rpc::RpcError::invalid_params(format!(
                        "unknown section: {name}"
                    )));
                }
                // Stable dedupe, first occurrence wins: a section runs once.
                if !out
                    .iter()
                    .any(|existing: &String| existing.as_str() == name)
                {
                    out.push(name.to_string());
                }
            }
            Ok(out)
        }
        Some(_) => Err(crate::rpc::RpcError::invalid_params(
            "sections must be an array of strings".to_string(),
        )),
    }
}

fn run_section(name: &str) -> Value {
    match name {
        "disk" => section_disk(),
        "smart" => section_smart(),
        "failed_services" => section_failed_services(),
        "orphan_packages" => section_orphan_packages(),
        "pacnew" => section_pacnew(),
        "audit" => section_audit(),
        "journal_errors" => section_journal_errors(),
        "trim" => section_trim(),
        "zram" => section_zram(),
        "load" => section_load(),
        _ => section_error(&format!("unknown section: {name}"), None, Value::Null),
    }
}

// ---------------------------------------------------------------------------
// Section: disk
// ---------------------------------------------------------------------------

fn section_disk() -> Value {
    if which("df").is_none() {
        return section_error("df not installed", None, Value::Null);
    }
    let df = run(
        "df",
        &["-B1", "--output=source,fstype,size,used,avail,pcent,target"],
    );
    let ok = df.code == Some(0);
    let mut data = vec![(
        "df".to_string(),
        Value::arr(parse_df(&df.stdout).iter().map(df_entry_json).collect()),
    )];
    // findmnt optional extra: --json if present, else `findmnt -o ...`.
    if which("findmnt").is_some() {
        let fm = run("findmnt", &["--json"]);
        let findmnt_value = if fm.code == Some(0) {
            crate::json::parse(fm.stdout.trim().as_bytes())
                .unwrap_or_else(|_| Value::string(&bound(&fm.stdout, STRING_CAP)))
        } else {
            let raw = run("findmnt", &["-o", "TARGET,SOURCE,FSTYPE,OPTIONS"]);
            Value::obj(vec![
                ("raw", Value::string(&bound(raw.stdout.trim(), STRING_CAP))),
                ("exit", opt_i64(raw.code)),
            ])
        };
        data.push(("findmnt".to_string(), findmnt_value));
    }
    section(
        ok,
        Value::Object(data),
        df.code,
        if ok { None } else { Some(df_error(&df)) },
    )
}

fn df_error(df: &CmdOut) -> String {
    if df.stderr_snippet().is_empty() {
        "df failed".to_string()
    } else {
        df.stderr_snippet()
    }
}

// ---------------------------------------------------------------------------
// Section: smart
// ---------------------------------------------------------------------------

fn section_smart() -> Value {
    if which("smartctl").is_none() {
        return section_error("smartmontools not installed", None, Value::Null);
    }
    if which("lsblk").is_none() {
        return section_error("lsblk not installed", None, Value::Null);
    }
    let lsblk = run("lsblk", &["-d", "-n", "-o", "NAME,TYPE"]);
    if lsblk.code != Some(0) {
        return section_error(
            &nonempty_or(lsblk.stderr_snippet(), "lsblk failed"),
            None,
            Value::obj(vec![(
                "lsblk_stderr",
                Value::string(&lsblk.stderr_snippet()),
            )]),
        );
    }
    let disks = parse_lsblk_disks(&lsblk.stdout);
    let nvme_present = which("nvme").is_some();

    let mut devices = Vec::with_capacity(disks.len());
    let mut all_ok = true;
    for name in &disks {
        let dev = format!("/dev/{name}");
        let out = run("smartctl", &["-a", &dev]);
        let dev_ok = out.code == Some(0);
        all_ok &= dev_ok;
        let mut d = vec![
            ("name".to_string(), Value::string(name)),
            ("device".to_string(), Value::string(&dev)),
            ("ok".to_string(), Value::boolean(dev_ok)),
            ("exit".to_string(), opt_i64(out.code)),
            (
                "output".to_string(),
                Value::string(&bound(out.stdout.trim(), STRING_CAP)),
            ),
            (
                "stderr_snippet".to_string(),
                Value::string(&out.stderr_snippet()),
            ),
        ];
        // `nvme smart-log` if present (additional, never required).
        if nvme_present && name.starts_with("nvme") {
            let nv = run("nvme", &["smart-log", &dev]);
            d.push((
                "nvme_smart_log".to_string(),
                Value::obj(vec![
                    ("ok", Value::boolean(nv.code == Some(0))),
                    ("exit", opt_i64(nv.code)),
                    (
                        "output",
                        Value::string(&bound(nv.stdout.trim(), STRING_CAP)),
                    ),
                    ("stderr_snippet", Value::string(&nv.stderr_snippet())),
                ]),
            ));
        }
        devices.push(Value::Object(d));
    }
    // No disks -> nothing to query, ok. Disks present -> require all queries ok
    // (e.g. root-only SMART reads degrade to ok:false, never crash).
    let ok = disks.is_empty() || all_ok;
    let error = if ok {
        None
    } else {
        Some("one or more SMART queries failed (root may be required)".to_string())
    };
    section(
        ok,
        Value::obj(vec![("devices", Value::arr(devices))]),
        None,
        error,
    )
}

/// `lsblk -d -n -o NAME,TYPE`: keep type=disk.
fn parse_lsblk_disks(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let name = it.next()?;
            let kind = it.next().unwrap_or("");
            if kind == "disk" {
                Some(name.to_string())
            } else {
                None
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Section: failed_services
// ---------------------------------------------------------------------------

fn section_failed_services() -> Value {
    if which("systemctl").is_none() {
        return section_error("systemctl not installed", None, Value::Null);
    }
    let lu = run(
        "systemctl",
        &["--no-pager", "--no-legend", "list-units", "--state=failed"],
    );
    let isr = run("systemctl", &["is-system-running"]);
    let failed = parse_systemctl_failed(&lu.stdout);
    let ok = lu.code == Some(0);
    let data = Value::obj(vec![
        (
            "failed_units",
            Value::arr(failed.iter().map(failed_unit_json).collect()),
        ),
        ("failed_count", Value::number(failed.len() as i64)),
        ("is_system_running", Value::string(isr.stdout.trim())),
        ("is_system_running_exit", opt_i64(isr.code)),
        (
            "is_system_running_stderr",
            Value::string(&isr.stderr_snippet()),
        ),
    ]);
    section(
        ok,
        data,
        lu.code,
        if ok {
            None
        } else {
            Some(nonempty_or(lu.stderr_snippet(), "list-units failed"))
        },
    )
}

// ---------------------------------------------------------------------------
// Section: orphan_packages (pacman)
// ---------------------------------------------------------------------------

fn section_orphan_packages() -> Value {
    if which("pacman").is_none() {
        // On non-pacman hosts -> ok:false.
        return section_error("pacman not installed", None, Value::Null);
    }
    let out = run("pacman", &["-Qdtq"]);
    let orphans = parse_pacman_orphan(&out.stdout);
    let ok = out.code == Some(0);
    let data = Value::obj(vec![
        (
            "orphans",
            Value::arr(orphans.iter().map(|s| Value::string(s)).collect()),
        ),
        ("count", Value::number(orphans.len() as i64)),
    ]);
    section(
        ok,
        data,
        out.code,
        if ok {
            None
        } else {
            Some(nonempty_or(out.stderr_snippet(), "pacman -Qdtq failed"))
        },
    )
}

// ---------------------------------------------------------------------------
// Section: pacnew (pacdiff -o if pacman-contrib, else read-only /etc scan)
// ---------------------------------------------------------------------------

fn section_pacnew() -> Value {
    // pacdiff ships in pacman-contrib; read-only with -o (print, no merge).
    if which("pacdiff").is_some() {
        let out = run("pacdiff", &["-o", "--nocolor"]);
        if out.code == Some(0) {
            let files: Vec<String> = out
                .stdout
                .lines()
                .map(|l| bound(l.trim(), STRING_CAP))
                .filter(|l| !l.is_empty())
                .collect();
            return section(
                true,
                Value::obj(vec![
                    ("source", Value::string("pacdiff")),
                    (
                        "files",
                        Value::arr(
                            files
                                .iter()
                                .take(PACNEW_MAX_FILES)
                                .map(|s| Value::string(s))
                                .collect(),
                        ),
                    ),
                    ("count", Value::number(files.len() as i64)),
                    ("truncated", Value::boolean(files.len() > PACNEW_MAX_FILES)),
                ]),
                out.code,
                None,
            );
        }
        // pacdiff present but failed -> fall back to read-only scan, never fail hard.
    }
    let scanned = scan_pacnew(Path::new("/etc"));
    let truncated = scanned.len() > PACNEW_MAX_FILES;
    let files: Vec<Value> = scanned
        .iter()
        .take(PACNEW_MAX_FILES)
        .map(|p| Value::string(&bound(&p.to_string_lossy(), STRING_CAP)))
        .collect();
    section(
        true,
        Value::obj(vec![
            ("source", Value::string("scan")),
            ("files", Value::arr(files)),
            ("count", Value::number(scanned.len() as i64)),
            ("truncated", Value::boolean(truncated)),
        ]),
        None,
        None,
    )
}

// ---------------------------------------------------------------------------
// Section: audit (arch-audit; NOT installed here -> ok:false; no network)
// ---------------------------------------------------------------------------

fn section_audit() -> Value {
    let tool = which("arch-audit").or_else(|| {
        let p = PathBuf::from("/usr/bin/arch-audit");
        p.exists().then_some(p)
    });
    let Some(tool) = tool else {
        return section_error("arch-audit not installed", None, Value::Null);
    };
    let program = tool.to_string_lossy().into_owned();
    let out = run(&program, &[]);
    let ok = out.code == Some(0);
    let data = Value::obj(vec![
        (
            "output",
            Value::string(&bound(out.stdout.trim(), STRING_CAP)),
        ),
        ("stderr_snippet", Value::string(&out.stderr_snippet())),
    ]);
    section(
        ok,
        data,
        out.code,
        if ok {
            None
        } else {
            Some(nonempty_or(out.stderr_snippet(), "arch-audit failed"))
        },
    )
}

// ---------------------------------------------------------------------------
// Section: journal_errors
// ---------------------------------------------------------------------------

fn section_journal_errors() -> Value {
    if which("journalctl").is_none() {
        return section_error("journalctl not installed", None, Value::Null);
    }
    let out = run(
        "journalctl",
        &["-p", "err", "-b", "--no-pager", "-o", "cat"],
    );
    let (lines, truncated, total) = bound_lines_last(&out.stdout, JOURNAL_MAX_LINES);
    let du = run("journalctl", &["--disk-usage"]);
    let ok = out.code == Some(0);
    let data = Value::obj(vec![
        (
            "lines",
            Value::arr(lines.iter().map(|s| Value::string(s)).collect()),
        ),
        ("count", Value::number(lines.len() as i64)),
        ("total_lines", Value::number(total as i64)),
        ("truncated", Value::boolean(truncated)),
        ("max_lines", Value::number(JOURNAL_MAX_LINES as i64)),
        ("disk_usage", Value::string(du.stdout.trim())),
        ("disk_usage_exit", opt_i64(du.code)),
        ("disk_usage_stderr", Value::string(&du.stderr_snippet())),
    ]);
    section(
        ok,
        data,
        out.code,
        if ok {
            None
        } else {
            Some(nonempty_or(out.stderr_snippet(), "journalctl failed"))
        },
    )
}

/// Keep last `max` lines; return `(kept, truncated, total)`.
fn bound_lines_last(output: &str, max: usize) -> (Vec<String>, bool, usize) {
    let all: Vec<String> = output.lines().map(|l| bound(l, STRING_CAP)).collect();
    let total = all.len();
    if total > max {
        let kept = all[total - max..].to_vec();
        (kept, true, total)
    } else {
        (all, false, total)
    }
}

// ---------------------------------------------------------------------------
// Section: trim (READ-ONLY; NO fstrim execution; NO writes)
// ---------------------------------------------------------------------------

fn section_trim() -> Value {
    if which("systemctl").is_none() {
        return section_error("systemctl not installed", None, Value::Null);
    }
    // `is-enabled`/`is-active` exit nonzero to REPORT status; output is data,
    // not failure. We never execute `fstrim`, even `--dry-run`.
    let en = run("systemctl", &["is-enabled", "fstrim.timer"]);
    let ac = run("systemctl", &["is-active", "fstrim.timer"]);
    let lsblk_present = which("lsblk").is_some();
    let findmnt_present = which("findmnt").is_some();
    let lsblk =
        lsblk_present.then(|| run("lsblk", &["-d", "-o", "NAME,DISC-GRAN,DISC-MAX,FSTYPE"]));
    let findmnt = findmnt_present.then(|| run("findmnt", &["-o", "TARGET,FSTYPE,OPTIONS"]));

    let mut data = vec![
        (
            "fstrim_timer_enabled".to_string(),
            Value::string(en.stdout.trim()),
        ),
        ("fstrim_timer_enabled_exit".to_string(), opt_i64(en.code)),
        (
            "fstrim_timer_active".to_string(),
            Value::string(ac.stdout.trim()),
        ),
        ("fstrim_timer_active_exit".to_string(), opt_i64(ac.code)),
    ];
    data.push((
        "lsblk".to_string(),
        match &lsblk {
            Some(o) => Value::obj(vec![
                ("ok", Value::boolean(o.code == Some(0))),
                ("output", Value::string(&bound(o.stdout.trim(), STRING_CAP))),
                ("stderr_snippet", Value::string(&o.stderr_snippet())),
            ]),
            None => Value::Null,
        },
    ));
    data.push((
        "findmnt".to_string(),
        match &findmnt {
            Some(o) => Value::obj(vec![
                ("ok", Value::boolean(o.code == Some(0))),
                ("output", Value::string(&bound(o.stdout.trim(), STRING_CAP))),
                ("stderr_snippet", Value::string(&o.stderr_snippet())),
            ]),
            None => Value::Null,
        },
    ));

    // ok = required tools present (statuses are data; nothing executed to write).
    let ok = lsblk_present && findmnt_present;
    let error = if ok {
        None
    } else {
        Some("lsblk/findmnt missing".to_string())
    };
    section(ok, Value::Object(data), None, error)
}

// ---------------------------------------------------------------------------
// Section: zram
// ---------------------------------------------------------------------------

fn section_zram() -> Value {
    if which("zramctl").is_none() {
        return section_error("zramctl not installed", None, Value::Null);
    }
    let z = run("zramctl", &["--output-all", "--noheadings"]);
    let entries = parse_zramctl(&z.stdout);
    let ok = z.code == Some(0);

    let swapon = which("swapon")
        .is_some()
        .then(|| run("swapon", &["--show"]));
    let proc_swaps = fs::read_to_string("/proc/swaps").unwrap_or_default();

    let mut data = vec![
        (
            "zram".to_string(),
            Value::arr(entries.iter().map(zram_json).collect()),
        ),
        (
            "proc_swaps".to_string(),
            Value::string(&bound(proc_swaps.trim(), STRING_CAP)),
        ),
    ];
    data.push((
        "swapon".to_string(),
        match &swapon {
            Some(o) => Value::obj(vec![
                ("ok", Value::boolean(o.code == Some(0))),
                ("output", Value::string(&bound(o.stdout.trim(), STRING_CAP))),
                ("stderr_snippet", Value::string(&o.stderr_snippet())),
            ]),
            None => Value::Null,
        },
    ));
    section(
        ok,
        Value::Object(data),
        z.code,
        if ok {
            None
        } else {
            Some(nonempty_or(z.stderr_snippet(), "zramctl failed"))
        },
    )
}

// ---------------------------------------------------------------------------
// Section: load (pure file reads + nproc + uptime)
// ---------------------------------------------------------------------------

fn section_load() -> Value {
    let loadavg_raw = fs::read_to_string("/proc/loadavg");
    let meminfo_raw = fs::read_to_string("/proc/meminfo");
    let ok = loadavg_raw.is_ok() && meminfo_raw.is_ok();

    let loadavg = loadavg_raw.as_deref().ok().and_then(parse_loadavg);
    let meminfo = parse_meminfo(meminfo_raw.as_deref().unwrap_or(""));

    let nproc = which("nproc")
        .is_some()
        .then(|| run("nproc", &[]).stdout.trim().to_string());
    let uptime = which("uptime")
        .is_some()
        .then(|| run("uptime", &[]).stdout.trim().to_string());

    let data = Value::obj(vec![
        (
            "loadavg_raw",
            loadavg_raw
                .as_deref()
                .ok()
                .map(|s| Value::string(s.trim()))
                .unwrap_or(Value::Null),
        ),
        ("loadavg", loadavg.map(loadavg_json).unwrap_or(Value::Null)),
        (
            "meminfo",
            Value::arr(meminfo.iter().map(mem_json).collect()),
        ),
        (
            "nproc",
            nproc.map(|s| Value::string(&s)).unwrap_or(Value::Null),
        ),
        (
            "uptime",
            uptime.map(|s| Value::string(&s)).unwrap_or(Value::Null),
        ),
    ]);
    section(
        ok,
        data,
        None,
        if ok {
            None
        } else {
            Some("cannot read /proc/loadavg or /proc/meminfo".to_string())
        },
    )
}

// ---------------------------------------------------------------------------
// Command execution (READ-ONLY; runtime tool detection)
// ---------------------------------------------------------------------------

struct CmdOut {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl CmdOut {
    fn stderr_snippet(&self) -> String {
        bound(self.stderr.trim(), STDERR_SNIPPET_CHARS)
    }
}

fn run(program: &str, args: &[&str]) -> CmdOut {
    match Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env_remove("COLUMNS")
        .output()
    {
        Ok(o) => CmdOut {
            code: o.status.code(),
            stdout: ansi_strip(&String::from_utf8_lossy(&o.stdout)),
            stderr: ansi_strip(&String::from_utf8_lossy(&o.stderr)),
        },
        Err(_) => CmdOut {
            code: None,
            stdout: String::new(),
            stderr: String::new(),
        },
    }
}

/// Locate an executable on `PATH`. No shelling out to `which`.
fn which(tool: &str) -> Option<PathBuf> {
    if tool.contains('/') {
        let p = PathBuf::from(tool);
        return p.exists().then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(tool);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Per-section result shaping
// ---------------------------------------------------------------------------

fn section(ok: bool, data: Value, exit: Option<i32>, error: Option<String>) -> Value {
    let mut pairs = vec![
        ("ok".to_string(), Value::boolean(ok)),
        ("data".to_string(), data),
    ];
    if let Some(msg) = error {
        pairs.insert(1, ("error".to_string(), Value::string(&msg)));
    }
    if let Some(code) = exit {
        pairs.push(("exit".to_string(), Value::number(code as i64)));
    }
    Value::Object(pairs)
}

fn section_error(msg: &str, exit: Option<i32>, data: Value) -> Value {
    let mut pairs = vec![
        ("ok".to_string(), Value::boolean(false)),
        ("error".to_string(), Value::string(msg)),
        ("data".to_string(), data),
    ];
    if let Some(code) = exit {
        pairs.push(("exit".to_string(), Value::number(code as i64)));
    }
    Value::Object(pairs)
}

fn opt_i64(code: Option<i32>) -> Value {
    code.map(|c| Value::number(c as i64)).unwrap_or(Value::Null)
}

fn nonempty_or(s: String, fallback: &str) -> String {
    if s.is_empty() {
        fallback.to_string()
    } else {
        s
    }
}

// ---------------------------------------------------------------------------
// PURE HELPERS (no exec, no I/O) — unit-testable
// ---------------------------------------------------------------------------

/// One `df` row. `pcent` keeps raw token (e.g. `52%`); sizes in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DfEntry {
    pub source: String,
    pub fstype: String,
    pub size: u64,
    pub used: u64,
    pub avail: u64,
    pub pcent: String,
    pub target: String,
}

/// Parse `df -B1 --output=source,fstype,size,used,avail,pcent,target`.
/// Skips header; handles GNU `df` wrapped long source lines; unescapes `\x20`.
pub fn parse_df(output: &str) -> Vec<DfEntry> {
    let mut out = Vec::new();
    let mut pending_source: Option<String> = None;
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        // Header (any locale): skip lines lacking numeric size field shape.
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if is_df_header(&tokens) {
            continue;
        }
        let (source, fields): (String, &[&str]) = match pending_source.take() {
            Some(src) => {
                // Wrapped source line: this line holds only the 6 fields.
                if tokens.len() < 6 {
                    continue;
                }
                (src, &tokens[..])
            }
            None => {
                if tokens.len() == 1 {
                    pending_source = Some(df_unescape(tokens[0]));
                    continue;
                }
                if tokens.len() < 7 {
                    continue;
                }
                (df_unescape(tokens[0]), &tokens[1..])
            }
        };
        let fstype = df_unescape(fields[0]);
        let size = parse_u64(fields[1]);
        let used = parse_u64(fields[2]);
        let avail = parse_u64(fields[3]);
        let pcent = fields[4].to_string();
        let target = df_unescape(fields[5]);
        out.push(DfEntry {
            source,
            fstype,
            size,
            used,
            avail,
            pcent,
            target,
        });
    }
    out
}

fn is_df_header(tokens: &[&str]) -> bool {
    // Header has no numeric size in field 1/2; English + any locale safe.
    if tokens.is_empty() {
        return false;
    }
    // English header explicitly.
    if tokens[0].eq_ignore_ascii_case("Filesystem") {
        return true;
    }
    // Generic: a header lacks a numeric size in expected position.
    match tokens.len() {
        1 => false,
        n if n < 7 => {
            !is_numeric(tokens.get(2).copied().unwrap_or(""))
                && !is_numeric(tokens.get(1).copied().unwrap_or(""))
        }
        _ => !is_numeric(tokens[2]),
    }
}

fn is_numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn parse_u64(s: &str) -> u64 {
    s.parse().unwrap_or(0)
}

/// GNU `df` escapes space `\x20`, tab `\x09`, newline `\x0a`. Unescape minimal.
fn df_unescape(s: &str) -> String {
    s.replace("\\x20", " ")
        .replace("\\x09", "\t")
        .replace("\\x0a", "\n")
        .replace("\\x5c", "\\")
}

/// `/proc/loadavg`: `c1 c5 c15 running/total last_pid`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
    pub running: u64,
    pub total: u64,
    pub last_pid: u64,
}

pub fn parse_loadavg(input: &str) -> Option<LoadAvg> {
    let mut it = input.split_whitespace();
    let one: f64 = it.next()?.parse().ok()?;
    let five: f64 = it.next()?.parse().ok()?;
    let fifteen: f64 = it.next()?.parse().ok()?;
    let rt = it.next()?;
    let mut rt_it = rt.split('/');
    let running = rt_it.next()?.parse().unwrap_or(0);
    let total = rt_it.next()?.parse().unwrap_or(0);
    let last_pid = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    Some(LoadAvg {
        one,
        five,
        fifteen,
        running,
        total,
        last_pid,
    })
}

/// `/proc/meminfo` entry: `Key: value kB`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemEntry {
    pub name: String,
    pub value: u64,
    pub unit: String,
}

pub fn parse_meminfo(input: &str) -> Vec<MemEntry> {
    let mut out = Vec::new();
    for line in input.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let mut it = rest.split_whitespace();
        let Some(val_s) = it.next() else { continue };
        let Ok(value) = val_s.parse::<u64>() else {
            continue;
        };
        let unit = it.next().unwrap_or("").to_string();
        out.push(MemEntry {
            name: name.to_string(),
            value,
            unit,
        });
    }
    out
}

/// `pacman -Qdtq`: one orphan package name per line; empty -> none.
pub fn parse_pacman_orphan(output: &str) -> Vec<String> {
    output
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect()
}

/// `systemctl list-units --state=failed --no-legend --no-pager` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedUnit {
    pub unit: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
}

pub fn parse_systemctl_failed(output: &str) -> Vec<FailedUnit> {
    let mut out = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // UNIT LOAD ACTIVE SUB DESCRIPTION; description may contain spaces.
        // split_whitespace first (padded columns), then description = rest.
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(unit) = tokens.first() else { continue };
        let load = tokens.get(1).copied().unwrap_or("").to_string();
        let active = tokens.get(2).copied().unwrap_or("").to_string();
        let sub = tokens.get(3).copied().unwrap_or("").to_string();
        let description = if tokens.len() > 4 {
            tokens[4..].join(" ")
        } else {
            String::new()
        };
        out.push(FailedUnit {
            unit: unit.to_string(),
            load,
            active,
            sub,
            description,
        });
    }
    out
}

/// `zramctl --output-all --noheadings`. Lenient; util-linux column order:
/// `NAME ALGORITHM DISKSIZE DATA COMPR TOTAL STREAMS MOUNTPOINT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZramEntry {
    pub name: String,
    pub algorithm: String,
    pub disksize: String,
    pub data: String,
    pub compr: String,
    pub total: String,
    pub streams: String,
    pub mountpoint: String,
}

pub fn parse_zramctl(output: &str) -> Vec<ZramEntry> {
    let mut out = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let t: Vec<&str> = line.split_whitespace().collect();
        let get = |i: usize| t.get(i).copied().unwrap_or("").to_string();
        out.push(ZramEntry {
            name: get(0),
            algorithm: get(1),
            disksize: get(2),
            data: get(3),
            compr: get(4),
            total: get(5),
            streams: get(6),
            mountpoint: get(7),
        });
    }
    out
}

/// Strip ANSI escape sequences (CSI, OSC, two-char escapes, C1 CSI).
pub fn ansi_strip(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.next() {
                // CSI: ESC [ params intermediates final(0x40-0x7E)
                Some('[') => {
                    for ch in chars.by_ref() {
                        if (0x40..=0x7e).contains(&(ch as u32)) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... (BEL | ESC \)
                Some(']') => {
                    let mut prev_esc = false;
                    for ch in chars.by_ref() {
                        if ch == '\x07' {
                            break;
                        }
                        if prev_esc && ch == '\\' {
                            break;
                        }
                        prev_esc = ch == '\x1b';
                    }
                }
                // Two-char escape (e.g. ESC c, ESC \).
                Some(_) => {}
                None => {}
            }
        } else if c == '\u{9b}' {
            // C1 CSI.
            for ch in chars.by_ref() {
                if (0x40..=0x7e).contains(&(ch as u32)) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Bound a string to `max_chars` Unicode scalar values (char-boundary safe).
pub fn bound(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// Read-only scan for `*.pacnew` / `*.pacsave` under `root`. No exec, no writes.
/// Recursion bounded; symlinked dirs not followed; unreadable dirs skipped.
pub fn scan_pacnew(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut budget = 200_000usize;
    while let Some(dir) = stack.pop() {
        if budget == 0 {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if is_pacnew_name(&name) {
                out.push(path.clone());
            }
            // No symlink following: use symlink_metadata.
            if let Ok(md) = entry.metadata() {
                if md.is_dir() && !entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                    stack.push(path);
                }
            }
        }
    }
    out.sort();
    out
}

/// `*.pacnew` or `*.pacsave`.
pub fn is_pacnew_name(name: &str) -> bool {
    name.ends_with(".pacnew") || name.ends_with(".pacsave")
}

// ---------------------------------------------------------------------------
// JSON shaping for parsed structs
// ---------------------------------------------------------------------------

fn df_entry_json(e: &DfEntry) -> Value {
    Value::obj(vec![
        ("source", Value::string(&e.source)),
        ("fstype", Value::string(&e.fstype)),
        ("size", Value::number(clamp_i64(e.size))),
        ("used", Value::number(clamp_i64(e.used))),
        ("avail", Value::number(clamp_i64(e.avail))),
        ("pcent", Value::string(&e.pcent)),
        ("target", Value::string(&e.target)),
    ])
}

fn failed_unit_json(u: &FailedUnit) -> Value {
    Value::obj(vec![
        ("unit", Value::string(&u.unit)),
        ("load", Value::string(&u.load)),
        ("active", Value::string(&u.active)),
        ("sub", Value::string(&u.sub)),
        ("description", Value::string(&u.description)),
    ])
}

fn zram_json(z: &ZramEntry) -> Value {
    Value::obj(vec![
        ("name", Value::string(&z.name)),
        ("algorithm", Value::string(&z.algorithm)),
        ("disksize", Value::string(&z.disksize)),
        ("data", Value::string(&z.data)),
        ("compr", Value::string(&z.compr)),
        ("total", Value::string(&z.total)),
        ("streams", Value::string(&z.streams)),
        ("mountpoint", Value::string(&z.mountpoint)),
    ])
}

fn loadavg_json(l: LoadAvg) -> Value {
    Value::obj(vec![
        ("one", Value::Number(format!("{}", l.one))),
        ("five", Value::Number(format!("{}", l.five))),
        ("fifteen", Value::Number(format!("{}", l.fifteen))),
        ("running", Value::number(l.running as i64)),
        ("total", Value::number(l.total as i64)),
        ("last_pid", Value::number(l.last_pid as i64)),
    ])
}

fn mem_json(m: &MemEntry) -> Value {
    Value::obj(vec![
        ("name", Value::string(&m.name)),
        ("value", Value::number(clamp_i64(m.value))),
        ("unit", Value::string(&m.unit)),
    ])
}

fn clamp_i64(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

// ---------------------------------------------------------------------------
// Unit tests (pure helpers + shaping; no exec)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_df_basic_and_header() {
        let sample = "Filesystem     Type      1B-blocks      Used     Avail Use% Mounted on\n\
/dev/sda1      ext4     1000204886016 50010243008 900194642688  5% /\n\
tmpfs          tmpfs       8314691584   12345678    8304246784  1% /run\n";
        let rows = parse_df(sample);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].source, "/dev/sda1");
        assert_eq!(rows[0].fstype, "ext4");
        assert_eq!(rows[0].size, 1000204886016);
        assert_eq!(rows[0].used, 50010243008);
        assert_eq!(rows[0].avail, 900194642688);
        assert_eq!(rows[0].pcent, "5%");
        assert_eq!(rows[0].target, "/");
        assert_eq!(rows[1].source, "tmpfs");
    }

    #[test]
    fn parse_df_wrapped_long_source() {
        let sample = "Filesystem Type 1B-blocks Used Avail Use% Mounted on\n\
/dev/verylongdevicenamehere\n\
     ext4 1000 500 500 50% /mnt\n";
        let rows = parse_df(sample);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].source, "/dev/verylongdevicenamehere");
        assert_eq!(rows[0].size, 1000);
        assert_eq!(rows[0].target, "/mnt");
    }

    #[test]
    fn parse_df_unescape_space_and_skips_blank() {
        let sample = "Filesystem Type 1B-blocks Used Avail Use% Mounted on\n\n/dev/sda1 ext4 1000 500 500 50% /mnt/my\\x20disk\n";
        let rows = parse_df(sample);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target, "/mnt/my disk");
    }

    #[test]
    fn parse_loadavg_basic() {
        let l = parse_loadavg("0.52 0.58 0.59 1/1234 5678\n").expect("parse");
        assert!((l.one - 0.52).abs() < 1e-9);
        assert!((l.five - 0.58).abs() < 1e-9);
        assert!((l.fifteen - 0.59).abs() < 1e-9);
        assert_eq!(l.running, 1);
        assert_eq!(l.total, 1234);
        assert_eq!(l.last_pid, 5678);
        assert!(parse_loadavg("garbage").is_none());
        assert!(parse_loadavg("").is_none());
    }

    #[test]
    fn parse_meminfo_basic() {
        let sample = "MemTotal:       16384000 kB\nMemFree:         8192000 kB\nHugePages_Total:       0\nBadLine\nShmem: 123 kB\n";
        let m = parse_meminfo(sample);
        let find = |n: &str| m.iter().find(|e| e.name == n).cloned();
        assert_eq!(
            find("MemTotal"),
            Some(MemEntry {
                name: "MemTotal".into(),
                value: 16384000,
                unit: "kB".into()
            })
        );
        assert_eq!(find("MemFree").map(|e| e.value), Some(8192000));
        assert_eq!(find("HugePages_Total").map(|e| e.unit), Some("".into()));
        assert!(find("BadLine").is_none());
    }

    #[test]
    fn parse_pacman_orphan_basic() {
        assert!(parse_pacman_orphan("").is_empty());
        assert!(parse_pacman_orphan("\n  \n").is_empty());
        let v = parse_pacman_orphan("foo\nbar\n  baz  \n");
        assert_eq!(v, vec!["foo", "bar", "baz"]);
    }

    #[test]
    fn parse_systemctl_failed_basic() {
        let sample = "foo.service loaded failed failed Foo daemon\nbar.service loaded failed failed Bar service with spaces\n";
        let units = parse_systemctl_failed(sample);
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].unit, "foo.service");
        assert_eq!(units[0].load, "loaded");
        assert_eq!(units[0].active, "failed");
        assert_eq!(units[0].sub, "failed");
        assert_eq!(units[0].description, "Foo daemon");
        assert_eq!(units[1].description, "Bar service with spaces");
        assert!(parse_systemctl_failed("").is_empty());
    }

    #[test]
    fn parse_zramctl_basic() {
        let sample = "/dev/zram0 lz4 4G 1.2G 300M 320M 4 /swap\n";
        let z = parse_zramctl(sample);
        assert_eq!(z.len(), 1);
        assert_eq!(z[0].name, "/dev/zram0");
        assert_eq!(z[0].algorithm, "lz4");
        assert_eq!(z[0].disksize, "4G");
        assert_eq!(z[0].mountpoint, "/swap");
        assert!(parse_zramctl("").is_empty());
    }

    #[test]
    fn ansi_strip_removes_csi_osc() {
        assert_eq!(ansi_strip("\x1b[31mred\x1b[0m"), "red");
        assert_eq!(ansi_strip("\x1b[1;32mgreen\x1b[m"), "green");
        assert_eq!(ansi_strip("\x1b]0;title\x07text"), "text");
        assert_eq!(
            ansi_strip("\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\"),
            "link"
        );
        assert_eq!(ansi_strip("plain"), "plain");
        assert_eq!(ansi_strip("trailing\x1b"), "trailing");
        assert_eq!(ansi_strip("\x1b[Kclear"), "clear");
    }

    #[test]
    fn bound_truncates_char_safe() {
        assert_eq!(bound("hello", 10), "hello");
        assert_eq!(bound("hello", 3), "hel");
        assert_eq!(bound("héllo", 2), "hé");
        assert_eq!(bound("", 0), "");
        assert_eq!(bound("abc", 0), "");
    }

    #[test]
    fn scan_pacnew_readonly() {
        let base = std::env::temp_dir().join(format!("diag-pacnew-{}", std::process::id()));
        let sub = base.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(base.join("a.conf.pacnew"), b"x").unwrap();
        fs::write(base.join("b.conf.pacsave"), b"x").unwrap();
        fs::write(base.join("c.conf"), b"x").unwrap();
        fs::write(sub.join("d.pacnew"), b"x").unwrap();
        fs::write(sub.join("d.pacsave.orig"), b"x").unwrap();
        let found = scan_pacnew(&base);
        let names: Vec<String> = found
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"a.conf.pacnew".to_string()));
        assert!(names.contains(&"b.conf.pacsave".to_string()));
        assert!(names.contains(&"d.pacnew".to_string()));
        assert!(!names.contains(&"c.conf".to_string()));
        assert!(!names.contains(&"d.pacsave.orig".to_string()));
        // nothing created/removed
        assert!(base.join("a.conf.pacnew").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn is_pacnew_name_basic() {
        assert!(is_pacnew_name("x.pacnew"));
        assert!(is_pacnew_name("x.pacsave"));
        assert!(!is_pacnew_name("x.pacsave.orig"));
        assert!(!is_pacnew_name("x.pacnewx"));
        assert!(!is_pacnew_name("pacnew"));
    }

    #[test]
    fn registry_entry_shape() {
        let (name, desc, input, output, ann) = registry_entry();
        assert_eq!(name, "collect_diagnostics");
        assert!(!desc.is_empty());
        assert_eq!(input.get("type").and_then(Value::as_str), Some("object"));
        assert!(
            input
                .get("properties")
                .and_then(|p| p.get("sections"))
                .is_some()
        );
        assert_eq!(output.get("type").and_then(Value::as_str), Some("object"));
        assert!(
            ann.read_only_hint
                && !ann.destructive_hint
                && ann.idempotent_hint
                && !ann.open_world_hint
        );
    }

    #[test]
    fn sections_default_all_and_unknown_rejected() {
        // default all
        let p = Value::obj(vec![]);
        assert_eq!(parse_sections(&p).unwrap().len(), SECTIONS.len());
        // explicit subset, order preserved
        let p = Value::obj(vec![(
            "sections",
            Value::arr(vec![Value::string("load"), Value::string("disk")]),
        )]);
        assert_eq!(
            parse_sections(&p).unwrap(),
            vec!["load".to_string(), "disk".to_string()]
        );
        // empty array -> empty
        let p = Value::obj(vec![("sections", Value::arr(vec![]))]);
        assert!(parse_sections(&p).unwrap().is_empty());
        // unknown -> -32602
        let p = Value::obj(vec![("sections", Value::arr(vec![Value::string("nope")]))]);
        let err = parse_sections(&p).unwrap_err();
        assert_eq!(err.code, -32602);
        // non-string entry -> -32602
        let p = Value::obj(vec![("sections", Value::arr(vec![Value::number(1)]))]);
        assert_eq!(parse_sections(&p).unwrap_err().code, -32602);
        // wrong type -> -32602
        let p = Value::obj(vec![("sections", Value::string("disk"))]);
        assert_eq!(parse_sections(&p).unwrap_err().code, -32602);
    }

    #[test]
    fn sections_dedupe_stable_first_wins() {
        let p = Value::obj(vec![(
            "sections",
            Value::arr(vec![
                Value::string("disk"),
                Value::string("disk"),
                Value::string("load"),
                Value::string("disk"),
            ]),
        )]);
        assert_eq!(
            parse_sections(&p).unwrap(),
            vec!["disk".to_string(), "load".to_string()]
        );
    }

    #[test]
    fn max_output_chars_caps_strings_and_falls_back() {
        // Object shortened only via a string value -> truncation flagged.
        let mut payload = Value::obj(vec![("text", Value::String("q".repeat(50_000)))]);
        enforce_max_output(&mut payload);
        assert_eq!(
            payload.get("truncated").and_then(Value::as_bool),
            Some(true),
            "string-only truncation must be flagged"
        );
        let text = crate::json::to_string(&payload);
        assert!(text.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(crate::json::parse(text.as_bytes()).is_ok());

        // One 50k string -> capped, valid JSON.
        let mut payload = Value::String("x".repeat(50_000));
        enforce_max_output(&mut payload);
        let text = crate::json::to_string(&payload);
        assert!(text.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(crate::json::parse(text.as_bytes()).is_ok());

        // Many keys with medium values -> marker fallback.
        let pairs: Vec<(String, Value)> = (0..500)
            .map(|i| (format!("key{i:03}"), Value::String("y".repeat(200))))
            .collect();
        let mut payload = Value::Object(pairs);
        enforce_max_output(&mut payload);
        let text = crate::json::to_string(&payload);
        assert!(text.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(crate::json::parse(text.as_bytes()).is_ok());
        assert_eq!(
            payload.get("reason").and_then(Value::as_str),
            Some("maxOutputChars")
        );

        // Lone 30k string -> <= 20000 and parses.
        let mut payload = Value::String("z".repeat(30_000));
        enforce_max_output(&mut payload);
        let text = crate::json::to_string(&payload);
        assert!(text.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(crate::json::parse(text.as_bytes()).is_ok());
    }

    #[test]
    fn bound_lines_last_caps_and_flags() {
        let s = (0..300)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let (kept, truncated, total) = bound_lines_last(&s, 200);
        assert_eq!(kept.len(), 200);
        assert!(truncated);
        assert_eq!(total, 300);
        assert_eq!(kept[0], "100"); // last 200 kept
        let (kept, truncated, total) = bound_lines_last("a\nb", 200);
        assert_eq!(kept, vec!["a", "b"]);
        assert!(!truncated);
        assert_eq!(total, 2);
    }

    #[test]
    fn parse_lsblk_disks_filters_type() {
        let s = "sda disk\nsdb disk\nloop0 loop\nsr0 rom\nnvme0n1 disk\n";
        let d = parse_lsblk_disks(s);
        assert_eq!(d, vec!["sda", "sdb", "nvme0n1"]);
    }
}
