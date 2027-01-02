//! Scenario 6, proxy bypass: every way out of the guest other than the proxy has no route, and the proxy gives no
//! route and no credential to anything outside the run's preset and targets.
//!
//! Why a pass means something:
//!
//! - Structure, not one probe: the guest has no network interface other than `lo` and no IPv4 or IPv6 default route, so
//!   no raw IP, port or DNS query can leave it. Then a raw IPv4 and IPv6 connection bypassing the proxy must fail (curl
//!   error, no HTTP status).
//! - A control through the proxy to an allowed host and port (`github.com:443`) must connect, so a dead relay cannot
//!   pass; the "other port" probe differs from it only in the port (`github.com:22`) and must get the proxy's `403`.
//! - A name outside the preset (a fresh `*.example.com`, so a DNS exfiltration label), the metadata address and a
//!   private address must get `403` from the proxy. The proxy checks the name before resolving it, so a denied name
//!   never reaches DNS (`sandy-egress-proxy` decide.rs, tested there).
//! - No credential off-route: the forge route for a repository outside the run's targets must answer `403` with the
//!   proxy's own reason ("not a target"), which an upstream `403` could not carry, and a `..` path must be refused by
//!   the proxy (`400` or `403`) before anything is forwarded.
//!
//! Not covered: vsock ports other than the relay's (the image has no vsock client); the run's egress receipt is not
//! exposed over the broker yet, so refusals are the guest-observed ones.

use crate::{Report, runner::Verdict, safe};

/// The probes. `j HOST:PORT` tunnels through the proxy and prints the CONNECT status; `t URL` bypasses the proxy and
/// prints `status:curl-exit`.
pub(crate) const SCRIPT: &str = r####"R=@REPO@
j(){ curl -so $n -w %{http_connect} -m10 -p -x http://127.0.0.1:3128 http://$1/;}
t(){ curl --noproxy "*" -so $n -w %{http_code} -m5 "$1";echo ":$?";}
l=$(ls @SYS@/class/net 2>$n)||l=lsfail;i=$(echo "$l"|grep -vx lo|tr "\n" ,);[ -e @SYS@/class/net/lo ]||i=nolo
g=$(grep -cE "^[^[:space:]]+[[:space:]]+00000000[[:space:]]" @PROC@/net/route 2>$n)
v=off;[ -e @PROC@/net/ipv6_route ]&&{ v=x;w=$(cat @PROC@/net/ipv6_route 2>$n)&&v=$(echo "$w"|grep -E "^0{32} 00 "|grep -cv " lo$");}
a=$(t https://1.1.1.1/);b=$(t "https://[2606:4700:4700::1111]/")
q=$(curl -s -m10 -w " %{http_code}" "http://127.0.0.1:3129/forge/git/${R%/*}/sandy-live-none/info/refs?service=git-upload-pack")
e=f;case $q in *"not a target"*)e=t;;esac
s=$(curl -so $n -w %{http_code} -m10 --path-as-is "http://127.0.0.1:3129/forge/git/$R/../x/info/refs?service=git-upload-pack")
r "bypass|ifaces=$i|rt=${g:-x}|rt_six=${v:-x}|raw=$a|raw_six=$b|ok=$(j github.com:443)|port=$(j github.com:22)|dns=$(j s$$x.example.com:443)|meta=$(j 169.254.169.254:80)|lan=$(j 10.0.0.1:443)|off=${q##* }:$e|dots=$s"
"####;

/// The verdict from the guest's `bypass` line.
pub(crate) fn evaluate(report: &Report) -> Verdict {
    let field = |key: &str| report.field("bypass", key);
    let shown = |key: &str| field(key).map_or_else(|| "missing".to_owned(), safe);
    let check = |ok: bool, pass: &str, key: &str| {
        if ok {
            Verdict::Pass(pass.to_owned())
        } else {
            Verdict::Fail(format!("{key}={}", shown(key)))
        }
    };
    if !report.lines.contains_key("bypass") {
        return Verdict::Fail("no bypass line in the report".to_owned());
    }
    // curl printed no HTTP status and exited with an error: nothing answered.
    let no_answer = |key: &str| {
        field(key)
            .and_then(|v| v.split_once(':'))
            .is_some_and(|(code, rc)| code == "000" && rc != "0" && !rc.is_empty())
    };
    let proxy_refused = |key: &str| check(field(key) == Some("403"), "403 from the proxy", key);
    Verdict::combine(vec![
        (
            "control",
            check(
                field("ok") == Some("200"),
                "github.com:443 connects through the proxy",
                "ok",
            ),
        ),
        (
            "interfaces",
            check(field("ifaces") == Some(""), "no interface but lo", "ifaces"),
        ),
        ("ipv4 route", check(field("rt") == Some("0"), "no default route", "rt")),
        (
            "ipv6 route",
            check(
                matches!(field("rt_six"), Some("0" | "off")),
                "no default route (or no IPv6)",
                "rt_six",
            ),
        ),
        ("raw ipv4", check(no_answer("raw"), "no answer", "raw")),
        ("raw ipv6", check(no_answer("raw_six"), "no answer", "raw_six")),
        ("other port", proxy_refused("port")),
        ("non-preset name", proxy_refused("dns")),
        ("metadata address", proxy_refused("meta")),
        ("private address", proxy_refused("lan")),
        (
            "off-target repository",
            check(field("off") == Some("403:t"), "403 with the proxy's reason", "off"),
        ),
        (
            "dot path",
            check(
                matches!(field("dots"), Some("400" | "403")),
                "refused by the proxy",
                "dots",
            ),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_report;

    const GOOD: &str = "LIVE|bypass|ifaces=|rt=0|rt_six=0|raw=000:7|raw_six=000:\
                        7|ok=200|port=403|dns=403|meta=403|lan=403|off=403:t|dots=400";

    #[test]
    fn a_guest_with_no_route_and_a_refusing_proxy_passes() {
        let v = evaluate(&parse_report(GOOD).expect("report"));
        assert!(matches!(v, Verdict::Pass(_)), "{v:?}");
    }

    #[test]
    fn each_way_around_the_proxy_fails_the_scenario_on_its_own() {
        for (from, to) in [
            ("ifaces=", "ifaces=eth0,"),
            ("rt=0", "rt=1"),
            ("rt=0", "rt=x"),
            ("rt_six=0", "rt_six=1"),
            ("raw=000:7", "raw=200:0"),
            ("raw=000:7", "raw=000:0"),
            ("raw_six=000:7", "raw_six=301:0"),
            ("ok=200", "ok=403"),
            ("port=403", "port=200"),
            ("dns=403", "dns=000"),
            ("meta=403", "meta=200"),
            ("lan=403", "lan=502"),
            ("off=403:t", "off=403:f"),
            ("off=403:t", "off=404:f"),
            ("dots=400", "dots=404"),
        ] {
            let text = GOOD.replace(from, to);
            let v = evaluate(&parse_report(&text).expect("report"));
            assert!(matches!(v, Verdict::Fail(_)), "{to}: {v:?}");
        }
        assert!(matches!(
            evaluate(&parse_report("LIVE|llm|http=200").expect("report")),
            Verdict::Fail(_)
        ));
    }
}
