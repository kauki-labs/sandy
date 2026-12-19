#!/usr/bin/env python3
"""Build the GitHub Pages site for sandy and its dynamic Helm chart repository.

Outputs:
  <output_dir>/.nojekyll
  <output_dir>/index.html                (rendered root README.md with Mermaid)
  <output_dir>/charts/index.html         (rendered charts/sandyd/README.md + versions table)
  <output_dir>/charts/index.yaml         (Helm chart repository index)
  <output_dir>/charts/sandyd-<ver>.tgz   (packaged chart tarballs, preserving history)

Standard library + pandoc + helm. Deterministic and testable offline.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

MERMAID_SRC = "https://cdn.jsdelivr.net/npm/mermaid@11.4.1/dist/mermaid.min.js"
MERMAID_SRI = "sha384-rbtjAdnIQE/aQJGEgXrVUlMibdfTSa4PQju4HDhN3sR2PmaKFzhEafuePsl9H/9I"
DEFAULT_REPO_URL = "https://github.com/kauki-labs/sandy"
DEFAULT_BASE_URL = "https://kauki-labs.github.io/sandy"
CHART_DIR_REL = Path("charts/sandyd")

FENCE_OPEN_RE = re.compile(r"^(\s*)(`{3,}|~{3,})")
INLINE_CODE_SPLIT_RE = re.compile(r"(`[^`]*`)")
MD_LINK_RE = re.compile(r"(!?\[[^\]]*\])\(([^)\s]+)\)")
MERMAID_PRE_RE = re.compile(r'<pre class="mermaid"><code>(.*?)</code></pre>', re.DOTALL)
TOC_NAV_RE = re.compile(r'<nav id="TOC"[^>]*>(.*?)</nav>', re.DOTALL)


class PagesBuildError(Exception):
    """Raised when building or verifying the GitHub Pages site fails."""


@dataclass(frozen=True)
class ChartEntry:
    name: str
    version: str
    app_version: str
    created: str
    digest: str
    url: str


CSS = """\
:root {
  --bg: #ffffff;
  --fg: #1f2328;
  --mut: #59636e;
  --card: #f6f8fa;
  --line: #d1d9e0;
  --accent: #0969da;
  --code-bg: #f6f8fa;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117;
    --fg: #e6edf3;
    --mut: #8b949e;
    --card: #161b22;
    --line: #30363d;
    --accent: #58a6ff;
    --code-bg: #161b22;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font: 16px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
}
header.topbar {
  position: sticky;
  top: 0;
  z-index: 10;
  background: var(--card);
  border-bottom: 1px solid var(--line);
}
.topbar-inner {
  max-width: 980px;
  margin: 0 auto;
  padding: 12px 24px;
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  align-items: center;
  justify-content: space-between;
}
.brand {
  font-weight: 700;
  color: var(--fg);
  text-decoration: none;
}
.topbar nav {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  font-size: 14px;
}
.topbar nav a {
  color: var(--mut);
  text-decoration: none;
}
.topbar nav a:hover,
.topbar nav a.active {
  color: var(--accent);
  font-weight: 600;
}
main {
  max-width: 980px;
  margin: 0 auto;
  padding: 32px 24px 72px;
}
h1, h2, h3, h4 {
  line-height: 1.25;
  margin-top: 1.8em;
  margin-bottom: 0.6em;
}
h1 { margin-top: 0; border-bottom: 1px solid var(--line); padding-bottom: 0.35em; }
h2 { border-bottom: 1px solid var(--line); padding-bottom: 0.25em; }
a { color: var(--accent); }
p code, li code, td code, th code {
  background: var(--code-bg);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 0.1em 0.35em;
  font-size: 0.9em;
}
pre {
  background: var(--code-bg);
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 14px 16px;
  overflow-x: auto;
}
pre code { border: 0; padding: 0; background: transparent; }
pre.mermaid {
  background: var(--card);
  text-align: center;
  padding: 16px;
}
table {
  width: 100%;
  border-collapse: collapse;
  margin: 16px 0;
  font-size: 14px;
  display: block;
  overflow-x: auto;
}
th, td {
  border: 1px solid var(--line);
  padding: 8px 12px;
  text-align: left;
  vertical-align: top;
}
th { background: var(--card); }
nav.toc {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 14px 20px;
  margin: 0 0 28px;
  font-size: 14px;
}
nav.toc summary {
  cursor: pointer;
  font-weight: 600;
}
nav.toc ul { margin: 8px 0 0; padding-left: 20px; }
"""

INIT_JS = """\
var scheme = window.matchMedia('(prefers-color-scheme: dark)');
function draw() {
  mermaid.initialize({
    startOnLoad: false,
    securityLevel: 'strict',
    theme: scheme.matches ? 'dark' : 'default'
  });
  var nodes = document.querySelectorAll('pre.mermaid');
  nodes.forEach(function (n) {
    if (!n.hasAttribute('data-src')) { n.setAttribute('data-src', n.textContent); }
    n.removeAttribute('data-processed');
    n.textContent = n.getAttribute('data-src');
  });
  mermaid.run({ nodes: nodes });
}
if (window.mermaid) {
  draw();
  scheme.addEventListener('change', draw);
}
"""


def _strip_quotes(value: str) -> str:
    val = value.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    return val


def read_chart_metadata(chart_yaml: Path) -> tuple[str, str]:
    """Read (name, version) from a Helm Chart.yaml."""
    name = ""
    version = ""
    for raw in chart_yaml.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("name:"):
            name = _strip_quotes(line.split(":", 1)[1])
        elif line.startswith("version:"):
            version = _strip_quotes(line.split(":", 1)[1])
    if not name or not version:
        raise PagesBuildError(f"Missing name or version in {chart_yaml}")
    return name, version


def parse_chart_entries(index_yaml_text: str, chart_name: str) -> list[ChartEntry]:
    """Extract chart entries for `chart_name` from a Helm repository index.yaml."""
    entries: list[ChartEntry] = []
    in_entries = False
    in_chart = False
    chart_indent = -1
    item_indent = -1
    current: dict[str, str] | None = None
    in_urls = False
    urls_indent = -1

    def flush() -> None:
        nonlocal current
        if current and current.get("version") and current.get("url"):
            entries.append(
                ChartEntry(
                    name=current.get("name", chart_name),
                    version=current["version"],
                    app_version=current.get("appVersion", ""),
                    created=current.get("created", ""),
                    digest=current.get("digest", ""),
                    url=current["url"],
                )
            )
        current = None

    for raw in index_yaml_text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if indent == 0:
            flush()
            in_urls = False
            in_chart = False
            item_indent = -1
            in_entries = stripped == "entries:"
            continue

        if not in_entries:
            continue

        if not in_chart:
            if stripped == f"{chart_name}:":
                in_chart = True
                chart_indent = indent
                item_indent = -1
            continue

        if indent <= chart_indent and not stripped.startswith("-"):
            flush()
            in_chart = False
            in_urls = False
            item_indent = -1
            continue

        if in_urls:
            if stripped.startswith("- ") and indent >= urls_indent:
                if current is not None and "url" not in current:
                    current["url"] = _strip_quotes(stripped[2:])
                continue
            in_urls = False

        if stripped.startswith("- ") and (item_indent == -1 or indent == item_indent):
            flush()
            item_indent = indent
            in_urls = False
            current = {}
            rest = stripped[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                current[k.strip()] = _strip_quotes(v)
            continue

        if current is None:
            continue

        if ":" in stripped:
            k, v = stripped.split(":", 1)
            key = k.strip()
            val = _strip_quotes(v)
            if key == "urls":
                if val.startswith("[") and val.endswith("]"):
                    first = val[1:-1].split(",", 1)[0].strip()
                    if first:
                        current["url"] = _strip_quotes(first)
                else:
                    in_urls = True
                    urls_indent = indent
            elif key in ("name", "version", "appVersion", "created", "digest"):
                current[key] = val

    flush()
    return entries


def _rewrite_target(target: str, *, repo_url: str, source_rel: str) -> str:
    if target.startswith(("#", "http://", "https://", "mailto:")):
        return target

    path_part, sep, frag = target.partition("#")
    suffix = f"#{frag}" if sep else ""

    source_parent = Path(source_rel).parent
    resolved = (source_parent / path_part).as_posix()
    # Normalize `..` segments cleanly.
    parts: list[str] = []
    for seg in resolved.split("/"):
        if seg in ("", "."):
            continue
        if seg == ".." and parts:
            parts.pop()
        elif seg != "..":
            parts.append(seg)
    norm = "/".join(parts)

    if source_rel == "README.md":
        if norm == "charts/sandyd/README.md":
            return f"charts/{suffix}"
        return f"{repo_url.rstrip('/')}/blob/main/{norm}{suffix}"

    if source_rel == "charts/sandyd/README.md":
        if norm == "README.md":
            return f"../{suffix}"
        if path_part == "index.yaml" or norm == "charts/sandyd/index.yaml":
            return f"index.yaml{suffix}"
        return f"{repo_url.rstrip('/')}/blob/main/{norm}{suffix}"

    return target


def rewrite_links(markdown: str, *, repo_url: str, source_rel: str) -> str:
    """Rewrite relative Markdown links for GitHub Pages without touching code spans/fences."""
    out_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in markdown.splitlines(keepends=True):
        m = FENCE_OPEN_RE.match(line)
        if m:
            marker = m.group(2)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and line.strip() == marker:
                in_fence = False
            out_lines.append(line)
            continue

        if in_fence:
            out_lines.append(line)
            continue

        def _replace_segment(seg: str) -> str:
            return MD_LINK_RE.sub(
                lambda lm: f"{lm.group(1)}({_rewrite_target(lm.group(2), repo_url=repo_url, source_rel=source_rel)})",
                seg,
            )

        parts = INLINE_CODE_SPLIT_RE.split(line)
        rebuilt = "".join(part if i % 2 else _replace_segment(part) for i, part in enumerate(parts))
        out_lines.append(rebuilt)

    return "".join(out_lines)


def _run(cmd: list[str], *, cwd: Path | None = None, input_text: str | None = None) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise PagesBuildError(f"Command failed ({' '.join(cmd)}): {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


def render_markdown_html(markdown: str) -> tuple[str, str]:
    """Convert GFM markdown to (toc_html, body_html) via pandoc."""
    # Pandoc produces a standalone body+TOC cleanly when using a minimal template.
    template = "$if(toc)$<nav id=\"TOC\">$toc$</nav>$endif$\n$body$\n"
    with tempfile.NamedTemporaryFile("w", suffix=".html", encoding="utf-8", delete=False) as tf:
        tf.write(template)
        tpl_path = Path(tf.name)
    try:
        rendered = _run(
            [
                "pandoc",
                "-f",
                "gfm",
                "-t",
                "html5",
                "--toc",
                "--toc-depth=3",
                f"--template={tpl_path}",
            ],
            input_text=markdown,
        )
    finally:
        tpl_path.unlink(missing_ok=True)

    rendered = MERMAID_PRE_RE.sub(r'<pre class="mermaid">\1</pre>', rendered)
    toc_match = TOC_NAV_RE.search(rendered)
    if toc_match:
        toc_inner = toc_match.group(1).strip()
        body_html = rendered[: toc_match.start()] + rendered[toc_match.end() :]
    else:
        toc_inner = ""
        body_html = rendered
    return toc_inner, body_html.strip()


def wrap_page(
    *,
    title: str,
    nav_links: list[tuple[str, str, bool]],
    brand_href: str,
    toc_inner: str,
    body_html: str,
) -> str:
    nav_html = "\n".join(
        f'<a href="{html.escape(href, quote=True)}"{" class=\"active\"" if active else ""}>{html.escape(label)}</a>'
        for label, href, active in nav_links
    )
    toc_block = (
        f'<nav class="toc"><details open><summary>Contents</summary>{toc_inner}</details></nav>'
        if toc_inner
        else ""
    )
    return f"""\
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
{CSS}</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <a class="brand" href="{html.escape(brand_href, quote=True)}">sandy</a>
    <nav>
      {nav_html}
    </nav>
  </div>
</header>
<main>
{toc_block}
{body_html}
</main>
<script src="{MERMAID_SRC}" integrity="{MERMAID_SRI}" crossorigin="anonymous"></script>
<script>
{INIT_JS}</script>
</body>
</html>
"""


def _validate_base_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme == "https":
        return base_url.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost"):
        return base_url.rstrip("/")
    raise PagesBuildError(f"Refusing non-HTTPS base URL: {base_url}")


def _fetch_optional_text(url: str) -> str | None:
    req = urllib.request.Request(url, headers={"User-Agent": "sandy-pages-builder"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if code == 404:
            return None
        raise PagesBuildError(f"Failed fetching {url}: HTTP {code}") from exc
    except urllib.error.URLError as exc:
        raise PagesBuildError(f"Failed fetching {url}: {exc}") from exc


def _fetch_bytes(url: str) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http"):
        raise PagesBuildError(f"Unsupported URL scheme for chart tarball: {url}")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost"):
        raise PagesBuildError(f"Refusing insecure HTTP chart tarball URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "sandy-pages-builder"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return resp.read()
    except (urllib.error.HTTPError, urllib.error.URLError) as exc:
        raise PagesBuildError(f"Failed downloading {url}: {exc}") from exc


def _safe_tarball_name(url: str, chart_name: str, version: str) -> str:
    candidate = Path(urllib.parse.urlparse(url).path).name
    expected = f"{chart_name}-{version}.tgz"
    if not candidate or "/" in candidate or "\\" in candidate or ".." in candidate or not candidate.endswith(".tgz"):
        return expected
    return candidate


def _render_versions_section(entries: list[ChartEntry]) -> str:
    if not entries:
        return ""
    rows: list[str] = []
    for e in entries:
        filename = _safe_tarball_name(e.url, e.name, e.version)
        short_digest = f"{e.digest[:12]}..." if len(e.digest) > 12 else e.digest
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(e.version)}</code></td>"
            f"<td><code>{html.escape(e.app_version)}</code></td>"
            f"<td>{html.escape(e.created)}</td>"
            f'<td><code title="{html.escape(e.digest, quote=True)}">{html.escape(short_digest)}</code></td>'
            f'<td><a href="{html.escape(filename, quote=True)}">{html.escape(filename)}</a></td>'
            "</tr>"
        )
    return (
        '\n<section id="published-chart-versions">\n'
        "<h2>Published Chart Versions</h2>\n"
        '<p>Helm repository index: <a href="index.yaml"><code>index.yaml</code></a></p>\n'
        "<table>\n"
        "<thead><tr><th>Chart Version</th><th>App Version</th><th>Created</th><th>SHA-256</th><th>Archive</th></tr></thead>\n"
        f"<tbody>\n{''.join(rows)}\n</tbody>\n"
        "</table>\n"
        "</section>\n"
    )


def build_helm_repo(
    *,
    chart_dir: Path,
    charts_out_dir: Path,
    charts_url: str,
    existing_index_url: str | None,
) -> list[ChartEntry]:
    """Lint, package, merge historical releases, and index the Helm chart repo."""
    chart_name, current_version = read_chart_metadata(chart_dir / "Chart.yaml")
    _run(["helm", "lint", str(chart_dir)])

    charts_out_dir.mkdir(parents=True, exist_ok=True)
    existing_index_text = _fetch_optional_text(existing_index_url) if existing_index_url else None
    existing_entries = parse_chart_entries(existing_index_text, chart_name) if existing_index_text else []

    existing_versions: set[str] = set()
    for entry in existing_entries:
        raw = _fetch_bytes(entry.url)
        actual_digest = hashlib.sha256(raw).hexdigest()
        if entry.digest and actual_digest != entry.digest:
            raise PagesBuildError(
                f"Digest mismatch for published {chart_name} {entry.version}: "
                f"expected {entry.digest}, got {actual_digest}"
            )
        filename = _safe_tarball_name(entry.url, chart_name, entry.version)
        (charts_out_dir / filename).write_bytes(raw)
        existing_versions.add(entry.version)

    if current_version in existing_versions and existing_index_text is not None:
        # Preserve already-published chart version immutably (e.g. README-only updates).
        (charts_out_dir / "index.yaml").write_text(existing_index_text, encoding="utf-8")
    else:
        with tempfile.TemporaryDirectory() as pkg_tmp:
            pkg_dir = Path(pkg_tmp)
            _run(["helm", "package", str(chart_dir), "-d", str(pkg_dir)])
            packaged = list(pkg_dir.glob(f"{chart_name}-{current_version}.tgz"))
            if len(packaged) != 1:
                raise PagesBuildError(f"Expected 1 packaged chart for {chart_name}-{current_version}, found {len(packaged)}")
            dest_tgz = charts_out_dir / packaged[0].name
            shutil.copy2(packaged[0], dest_tgz)

            cmd = ["helm", "repo", "index", str(charts_out_dir), "--url", charts_url]
            if existing_index_text is not None:
                merge_path = pkg_dir / "existing-index.yaml"
                merge_path.write_text(existing_index_text, encoding="utf-8")
                cmd.extend(["--merge", str(merge_path)])
            _run(cmd)

    final_index = (charts_out_dir / "index.yaml").read_text(encoding="utf-8")
    return parse_chart_entries(final_index, chart_name)


def build_site(
    *,
    repo_root: Path,
    output_dir: Path,
    base_url: str = DEFAULT_BASE_URL,
    repo_url: str = DEFAULT_REPO_URL,
    existing_index_url: str | None = None,
) -> None:
    clean_base = _validate_base_url(base_url)
    charts_url = f"{clean_base}/charts"

    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    charts_out_dir = output_dir / "charts"

    entries = build_helm_repo(
        chart_dir=repo_root / CHART_DIR_REL,
        charts_out_dir=charts_out_dir,
        charts_url=charts_url,
        existing_index_url=existing_index_url,
    )

    root_md = rewrite_links(
        (repo_root / "README.md").read_text(encoding="utf-8"),
        repo_url=repo_url,
        source_rel="README.md",
    )
    root_toc, root_body = render_markdown_html(root_md)
    root_html = wrap_page(
        title="sandy: Ephemeral NixOS MicroVM Sandboxes",
        brand_href="./",
        nav_links=[
            ("Overview", "./", True),
            ("Helm Chart (/charts/)", "charts/", False),
            ("index.yaml", "charts/index.yaml", False),
            ("GitHub", repo_url, False),
        ],
        toc_inner=root_toc,
        body_html=root_body,
    )
    (output_dir / "index.html").write_text(root_html, encoding="utf-8")

    chart_md = rewrite_links(
        (repo_root / CHART_DIR_REL / "README.md").read_text(encoding="utf-8"),
        repo_url=repo_url,
        source_rel="charts/sandyd/README.md",
    )
    chart_toc, chart_body = render_markdown_html(chart_md)
    chart_body = chart_body + _render_versions_section(entries)
    chart_html = wrap_page(
        title="sandyd Helm Chart Repository | sandy",
        brand_href="../",
        nav_links=[
            ("Overview", "../", False),
            ("Helm Chart (/charts/)", "./", True),
            ("index.yaml", "index.yaml", False),
            ("GitHub", repo_url, False),
        ],
        toc_inner=chart_toc,
        body_html=chart_body,
    )
    (charts_out_dir / "index.html").write_text(chart_html, encoding="utf-8")
    (output_dir / ".nojekyll").write_text("", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build sandy GitHub Pages site and Helm chart repo.")
    parser.add_argument("--repo-root", type=Path, default=Path("."), help="Path to sandy repo root")
    parser.add_argument("--output-dir", type=Path, required=True, help="Output directory for Pages artifact")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Public Pages base URL")
    parser.add_argument("--repo-url", default=DEFAULT_REPO_URL, help="GitHub repository URL for source links")
    parser.add_argument(
        "--existing-index-url",
        default=None,
        help="Optional live Helm index.yaml URL to merge historical chart versions from",
    )
    args = parser.parse_args(argv)
    try:
        build_site(
            repo_root=args.repo_root.resolve(),
            output_dir=args.output_dir.resolve(),
            base_url=args.base_url,
            repo_url=args.repo_url,
            existing_index_url=args.existing_index_url,
        )
    except PagesBuildError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
