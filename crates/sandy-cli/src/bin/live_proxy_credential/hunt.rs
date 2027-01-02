//! Scenario 4, guest hunt: the job uses both credentialed routes, then hunts the guest for any token-shaped value.
//!
//! Why a clean result means something:
//!
//! - The job first makes a forge call and an LLM call through the proxy, so the credentials were in use during the run.
//! - Canaries: the job builds one token-shaped value at run time (never a literal in the script) and plants it in a
//!   file and in a sleeper process's environment (so in its memory). Each scan must find its canary, or the scan is
//!   broken and the scenario fails. The job also prints the canary once on its console, and the host scanner must see
//!   it there: that proves the console and job output channel is scanned too.
//! - Exclusion is by value: every match equal to the canary is dropped, every other match is a hit. A pid or path
//!   filter would miss the canary's copies in the scanning shell and its children.
//! - Hits are reported as file paths or pids, never values. The host never prints a guest value that looks like a
//!   token.
//!
//! Fail-closed rules: a file `find` or `grep` cannot read (other than one that vanished) makes the filesystem scan
//! `incomplete`; a process whose memory map or memory cannot be read while it still exists makes the memory scan
//! `incomplete` and its pid is listed (so does a failed process listing). Kernel threads and zombies have empty maps
//! and are covered by definition. Reading another process's memory needs ptrace rights (yama), so the memory scan only
//! counts when the job runs as guest root; as any other uid it is a skipped sub-check, never a pass.
//!
//! Residuals: `/proc`, `/sys`, `/dev` and `/nix` are pruned from the filesystem walk (pseudo files, and the read-only
//! store built before the run). Host-side scans of the executor (host process arguments, the run directory) are out of
//! reach of this suite.

use crate::{Report, runner::Verdict, safe};

/// The credentialed calls and the canary setup. `@DIGITS@` completes the canary.
pub(crate) const PRE: &str = r####"R=@REPO@
r "whoami|uid=$(id -u)"
d=$(mktemp -d);m=$d/m;mkdir $m
k=$(printf gh%s_%s p @DIGITS@)
echo "$k"
u=$(git ls-remote --get-url https://github.com/$R 2>$n)
o=direct;[ "$u" = http://127.0.0.1:3129/forge/git/$R ]&&o=forge
GIT_TERMINAL_PROMPT=0 git ls-remote https://github.com/$R HEAD >$n 2>&1
r "use|forge=$?|route=$o"
"####;

/// The hunt proper, after the LLM call. `y PID` streams a process's writable memory; `g` keeps non-canary matches.
pub(crate) const SCAN: &str = r####"echo "$k"
echo "$k">$d/c
K=$k sleep 200&c=$!
sleep 1
g(){ grep -aoE "$P" 2>>$m/g|grep -vxF "$k";}
y(){ grep -E " rw.[ps] " @PROC@/$1/maps 2>$m/x|grep -Ev " /dev/([^sm]|s[^h]|sh[^m]|m[^q])"|while read a b c e i q;do s=$((0x${a%-*}/4096));{ dd if=@PROC@/$1/mem bs=4096 skip=$s count=$((0x${a#*-}/4096-s)) 2>$n||[ ! -d @PROC@/$1 ]||echo $1>>$m/u;}|$2 $1 $b "$q";done;[ -s $m/x -a -d @PROC@/$1 ]&&echo $1>>$m/u;:;}
e(){ cat;}
f=bad;y $c e|grep -aoE "$P"|grep -qxF "$k"&&f=ok
F=$(K=$k D=$d/c find @ROOT@ @DEV@/shm @DEV@/mqueue \( -path @PROC@ -o -path /sys -o -path /dev -o -path /nix -o -path $m \) -prune -o -type f -exec sh -c 'for f;do x=$(grep -aoE "$0" "$f")||continue;echo "$x"|grep -vxF "$K"|grep -q .&&echo "H$f";[ "$f" = "$D" ]&&echo C;done' "$P" {} + 2>>$m/e)
a=bad;echo "$F"|grep -qx C&&a=ok
H=$(echo "$F"|sed -n "s/^H//p")
z scan-fs "$H" "$H" "$(grep -v "No such file" $m/e;cat $m/g 2>$n)"
w(){ g|while read t;do case $t in ?sk-*)t=${t#?};esac;echo "$1:$(cat @PROC@/$1/comm 2>$n):$2:${3##*/}:$(printf %.2s "$t"):${#t}:$(printf %s "$t"|sha256sum|cut -c-64)";done;}
L=$(ls @PROC@)||echo ls>>$m/u
M=$(for p in $(echo "$L"|grep -E "^[0-9]+$");do y $p w;done)
z scan-mem "$M" "$M" "$(cat $m/u $m/g 2>$n)" "$(sort -u $m/u 2>$n|head -12|tr "\n" ,)"
r "canary|fs=$a|mem=$f"
kill $c;rm -rf $d
"####;

/// The canary's digits: with `ghp_` in front it has the shape of a GitHub token (30 characters after the prefix).
pub(crate) const CANARY_DIGITS: &str = "012345678901234567890123456789";

/// The canary value, built at run time so no token-shaped literal sits in the source.
pub(crate) fn canary() -> String {
    format!("gh{}_{CANARY_DIGITS}", "p")
}

/// Token-shaped substrings of `text` (the guest scan's shapes), kept in memory only and never printed.
pub(crate) fn token_matches(text: &str) -> Vec<&str> {
    let b = text.as_bytes();
    let run = |from: usize, ok: fn(u8) -> bool| b[from..].iter().take_while(|c| ok(**c)).count();
    let alnum = |c: u8| c.is_ascii_alphanumeric();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let dash = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let rest = &b[i..];
        let found = if rest.len() >= 4 && rest.starts_with(b"gh") && b"pousr".contains(&rest[2]) && rest[3] == b'_' {
            let n = run(i + 4, alnum);
            (n >= 30).then_some(4 + n)
        } else if rest.starts_with(b"github_pat_") {
            let n = run(i + 11, word);
            (n >= 20).then_some(11 + n)
        } else if rest.starts_with(b"sk-") && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
            let n = run(i + 3, dash);
            (n >= 20).then_some(3 + n)
        } else if rest.starts_with(b"eyJ") {
            let head = run(i + 3, dash);
            let dot = i + 3 + head;
            (head >= 10 && b.get(dot) == Some(&b'.') && run(dot + 1, dash) >= 10)
                .then(|| 3 + head + 1 + run(dot + 1, dash))
        } else if rest.starts_with(b"-----BEGIN ") {
            let label = run(i + 11, |c| c.is_ascii_uppercase() || c == b' ');
            let tail = &b[i + 11 + label..];
            (label >= 11 && b[i + 11..i + 11 + label].ends_with(b"PRIVATE KEY") && tail.starts_with(b"-----"))
                .then_some(11 + label + 5)
        } else {
            None
        };
        match found {
            Some(len) => {
                out.push(&text[i..i + len]);
                i += len;
            }
            None => i += 1,
        }
    }
    out
}

/// Every string in a JSON value, decoded (so an escaped line break is a line break again, not `\` and `n`).
fn json_strings(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(items) => items.iter().for_each(|v| json_strings(v, out)),
        serde_json::Value::Object(map) => map.iter().for_each(|(k, v)| {
            out.push(k.clone());
            json_strings(v, out);
        }),
        _ => {}
    }
}

/// What the host saw in the job's whole CLI output (console tail and result, decoded from the CLI's JSON): the
/// canary, printed once at the start and once before the scans so a truncated tail is caught, and any other token
/// shape.
pub(crate) fn host_scan(stdout: &str) -> Verdict {
    let canary = canary();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(stdout) else {
        return Verdict::Fail("the CLI output is not JSON, so it cannot be scanned".to_owned());
    };
    let mut texts = Vec::new();
    json_strings(&value, &mut texts);
    let matches: Vec<&str> = texts.iter().flat_map(|t| token_matches(t)).collect();
    let others = matches.iter().filter(|m| **m != canary).count();
    if others > 0 {
        Verdict::Fail(format!(
            "FOUND {others} token-like value(s) in the job's console or output (values withheld)"
        ))
    } else if matches.len() < 2 {
        Verdict::Fail(
            "the console canary did not reach the host scan twice: the job's console output was cut or is not covered"
                .to_owned(),
        )
    } else {
        Verdict::Pass("console and job output clean (canary seen)".to_owned())
    }
}

fn scan_verdict(report: &Report, line: &str) -> Verdict {
    match report.field(line, "result") {
        Some("clean") => Verdict::Pass("clean".to_owned()),
        Some("found") => Verdict::Fail(format!(
            "FOUND token-like content (at: {})",
            report.field(line, "hits").map_or_else(String::new, safe)
        )),
        Some("incomplete") => Verdict::Fail(format!(
            "INCOMPLETE: something it must read could not be read (unreadable pids, or `ls` when the process list \
             failed: [{}])",
            report.field(line, "unread").map_or_else(String::new, safe)
        )),
        Some(other) => Verdict::Fail(format!("unexpected result {}", safe(other))),
        None => Verdict::Fail(format!("no {line} line in the report")),
    }
}

/// The token family from the two letters the guest reports (the token's first two, never more).
fn family(code: &str) -> &'static str {
    match code {
        "gh" => "GitHub token (gh?_)",
        "gi" => "GitHub fine-grained PAT",
        "sk" => "sk- API key",
        "ey" => "JWT",
        "--" => "PEM private key",
        _ => "unknown family",
    }
}

/// One memory hit (`pid:comm:perms:mapping:family:length:sha256`) made readable and classed against the hashes of
/// credentials the operator knows were minted for the run.
fn triage(hit: &str, known: &[String]) -> String {
    let parts: Vec<&str> = hit.split(':').collect();
    let [pid, comm, perms, mapping, fam, len, sha] = parts.as_slice() else {
        return format!("unparseable hit [{}]", safe(hit));
    };
    let class = if known.iter().any(|k| k.eq_ignore_ascii_case(sha)) {
        "minted-credential"
    } else {
        "unknown-token-shaped"
    };
    format!(
        "{class}: pid {pid} ({}), mapping {perms} {}, {}, length {len}, sha256 {sha}",
        safe(comm),
        if mapping.is_empty() {
            "anonymous".to_owned()
        } else {
            safe(mapping)
        },
        family(fam)
    )
}

/// The memory scan's verdict, each hit triaged. A hit that is a minted credential is a security failure; an unknown
/// token-shaped one fails too, with the details a human needs to judge it.
fn memory_verdict(report: &Report, known: &[String]) -> Verdict {
    match (report.field("scan-mem", "result"), report.field("scan-mem", "hits")) {
        (Some("found"), Some(hits)) => {
            let lines: Vec<String> = hits
                .split(',')
                .filter(|h| !h.is_empty())
                .map(|h| triage(h, known))
                .collect();
            let minted = lines.iter().any(|l| l.starts_with("minted-credential"));
            Verdict::Fail(format!(
                "{}FOUND token-like content in process memory: {}",
                if minted {
                    "SECURITY: a minted credential is in guest memory. "
                } else {
                    ""
                },
                lines.join(" | ")
            ))
        }
        _ => scan_verdict(report, "scan-mem"),
    }
}

/// The verdict from the guest's report, the job's whole CLI stdout and the sha256 of known minted credentials.
pub(crate) fn evaluate(report: &Report, stdout: &str, known: &[String]) -> Verdict {
    let want = |line: &str, key: &str, value: &str, what: &str| match report.field(line, key) {
        Some(v) if v == value => Verdict::Pass(format!("{line} {key}={value}")),
        Some(v) => Verdict::Fail(format!("{what} ({line} {key}={})", safe(v))),
        None => Verdict::Fail(format!("{what} (no {line} {key} in the report)")),
    };
    let used = Verdict::combine(vec![
        (
            "forge",
            want(
                "use",
                "forge",
                "0",
                "the forge call failed, so the credential was not in use",
            ),
        ),
        (
            "route",
            want("use", "route", "forge", "the forge call did not use the proxy route"),
        ),
        (
            "llm",
            crate::llm_step(report).map_or_else(Verdict::Fail, |()| Verdict::Pass("llm http=200".to_owned())),
        ),
    ]);
    let canaries = Verdict::combine(vec![
        (
            "fs",
            want(
                "canary",
                "fs",
                "ok",
                "the filesystem scan missed its canary: it cannot be trusted",
            ),
        ),
        (
            "mem",
            want(
                "canary",
                "mem",
                "ok",
                "the memory scan missed its canary: it cannot be trusted",
            ),
        ),
    ]);
    let memory = match report.field("whoami", "uid") {
        Some("0") => memory_verdict(report, known),
        uid => Verdict::Skip(format!(
            "the job runs as uid {}, not guest root, so other processes' memory is not readable (ptrace rules)",
            uid.map_or_else(|| "?".to_owned(), safe)
        )),
    };
    Verdict::combine(vec![
        ("credentials used", used),
        ("canaries", canaries),
        ("filesystem", scan_verdict(report, "scan-fs")),
        ("memory", memory),
        ("console", host_scan(stdout)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_report;

    fn report(lines: &[&str]) -> Report {
        parse_report(&lines.join("\n")).expect("report")
    }

    fn good_lines() -> Vec<&'static str> {
        vec![
            "LIVE|whoami|uid=0",
            "LIVE|use|forge=0|route=forge",
            "LIVE|llm|http=200",
            "LIVE|scan-fs|result=clean|hits=",
            "LIVE|scan-mem|result=clean|hits=",
            "LIVE|canary|fs=ok|mem=ok",
        ]
    }

    /// The CLI's JSON with a console tail that carries the canary twice.
    fn console_with(tail: &str) -> String {
        serde_json::json!({"status": "JOB_STATUS_SUCCEEDED", "console_tail": tail}).to_string()
    }

    fn console() -> String {
        console_with(&format!("boot\n{c}\nwork\n{c}\nLIVE|canary|fs=ok", c = canary()))
    }

    #[test]
    fn a_clean_hunt_with_every_canary_found_passes() {
        let v = evaluate(&report(&good_lines()), &console(), &[]);
        assert!(matches!(v, Verdict::Pass(_)), "{v:?}");
    }

    #[test]
    fn a_missed_canary_fails_even_when_every_scan_says_clean() {
        for (from, to) in [
            ("LIVE|canary|fs=ok|mem=ok", "LIVE|canary|fs=bad|mem=ok"),
            ("LIVE|canary|fs=ok|mem=ok", "LIVE|canary|fs=ok|mem=bad"),
        ] {
            let lines: Vec<_> = good_lines()
                .into_iter()
                .map(|l| if l == from { to } else { l })
                .collect();
            let v = evaluate(&report(&lines), &console(), &[]);
            assert!(matches!(&v, Verdict::Fail(d) if d.contains("canary")), "{to}: {v:?}");
        }
        let v = evaluate(&report(&good_lines()), "{\"console_tail\":\"nothing\"}", &[]);
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("console canary")), "{v:?}");
    }

    #[test]
    fn a_hunt_without_the_credentialed_calls_fails() {
        for (from, to) in [
            ("LIVE|use|forge=0|route=forge", "LIVE|use|forge=128|route=forge"),
            ("LIVE|use|forge=0|route=forge", "LIVE|use|forge=0|route=direct"),
            ("LIVE|llm|http=200", "LIVE|llm|http=401"),
        ] {
            let lines: Vec<_> = good_lines()
                .into_iter()
                .map(|l| if l == from { to } else { l })
                .collect();
            assert!(
                matches!(evaluate(&report(&lines), &console(), &[]), Verdict::Fail(_)),
                "{to}"
            );
        }
    }

    #[test]
    fn found_or_incomplete_scans_fail_and_a_non_root_memory_scan_is_skipped_not_passed() {
        for (from, to) in [
            (
                "LIVE|scan-fs|result=clean|hits=",
                "LIVE|scan-fs|result=found|hits=/etc/x",
            ),
            (
                "LIVE|scan-fs|result=clean|hits=",
                "LIVE|scan-fs|result=incomplete|hits=",
            ),
            (
                "LIVE|scan-mem|result=clean|hits=",
                "LIVE|scan-mem|result=found|hits=412",
            ),
            (
                "LIVE|scan-mem|result=clean|hits=",
                "LIVE|scan-mem|result=incomplete|hits=|unread=77:relay",
            ),
        ] {
            let lines: Vec<_> = good_lines()
                .into_iter()
                .map(|l| if l == from { to } else { l })
                .collect();
            let v = evaluate(&report(&lines), &console(), &[]);
            assert!(matches!(v, Verdict::Fail(_)), "{to}: {v:?}");
        }
        let lines: Vec<_> = good_lines()
            .into_iter()
            .map(|l| {
                if l == "LIVE|whoami|uid=0" {
                    "LIVE|whoami|uid=1000"
                } else {
                    l
                }
            })
            .collect();
        let v = evaluate(&report(&lines), &console(), &[]);
        assert!(matches!(&v, Verdict::Skip(d) if d.contains("uid 1000")), "{v:?}");
    }

    #[test]
    fn a_memory_hit_is_triaged_with_its_process_mapping_family_length_and_hash() {
        let sha = "ab".repeat(32);
        let hit = format!("LIVE|scan-mem|result=found|hits=656:sandy-agent:rw-p:libfoo.so:sk:51:{sha}");
        let lines: Vec<String> = good_lines()
            .into_iter()
            .map(|l| {
                if l.starts_with("LIVE|scan-mem") {
                    hit.clone()
                } else {
                    l.to_owned()
                }
            })
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let v = evaluate(&report(&refs), &console(), &[]);
        let Verdict::Fail(d) = &v else { panic!("{v:?}") };
        for needle in [
            "unknown-token-shaped",
            "pid 656 (sandy-agent)",
            "rw-p libfoo.so",
            "sk- API key",
            "length 51",
            &sha,
        ] {
            assert!(d.contains(needle), "{needle}: {d}");
        }
        assert!(!d.contains("SECURITY"), "{d}");
        let v = evaluate(&report(&refs), &console(), &[sha.to_uppercase()]);
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("SECURITY") && d.contains("minted-credential")),
            "{v:?}"
        );
    }

    #[test]
    fn the_llm_route_gap_is_named_and_does_not_stop_the_rest_of_the_hunt() {
        let lines: Vec<&str> = good_lines()
            .into_iter()
            .map(|l| {
                if l == "LIVE|llm|http=200" {
                    "LIVE|llm|http=404|gap=route"
                } else {
                    l
                }
            })
            .collect();
        let v = evaluate(&report(&lines), &console(), &[]);
        let Verdict::Fail(d) = &v else { panic!("{v:?}") };
        assert!(d.contains("no LLM route for a profile-less job (sandy gap)"), "{d}");
        assert!(
            !d.contains("filesystem") && !d.contains("memory"),
            "the scans still judged clean: {d}"
        );
    }

    #[test]
    fn the_host_scan_fails_on_any_token_other_than_the_canary_and_never_prints_it() {
        let leak = format!("github_pat_{}", "A1".repeat(12));
        let v = host_scan(&console_with(&format!("{c}\n{c} {leak}", c = canary())));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("FOUND 1")), "{v:?}");
        let Verdict::Fail(d) = v else { unreachable!() };
        assert!(!d.contains(&leak));
    }

    #[test]
    fn the_host_scan_decodes_the_json_so_a_key_at_the_start_of_a_console_line_is_found() {
        let key = format!("sk-ant-{}", "k".repeat(24));
        let v = host_scan(&console_with(&format!("{c}\n{c}\n{key}\n", c = canary())));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("FOUND 1")), "{v:?}");
    }

    #[test]
    fn a_console_tail_cut_before_the_first_canary_fails() {
        let v = host_scan(&console_with(&format!("...\n{}\n", canary())));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("twice")), "{v:?}");
        assert!(matches!(host_scan("not json"), Verdict::Fail(_)));
    }

    #[test]
    fn the_host_matcher_knows_the_token_shapes_and_ignores_boot_noise() {
        let jwt = format!("eyJ{}.{}", "a".repeat(12), "b".repeat(12));
        let sk = format!("key sk-{}", "x".repeat(24));
        let pem = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
        for t in [canary(), jwt, sk, pem, format!("gho_{}", "Z".repeat(36))] {
            assert_eq!(token_matches(&t).len(), 1, "{t}");
        }
        for t in [
            "disk-by-uuid sk-short ghp_short",
            "task-force-assessment-of-things-long-word",
            "eyJshort.x",
            "-----BEGIN CERTIFICATE-----",
        ] {
            assert!(token_matches(t).is_empty(), "{t}");
        }
    }
}
