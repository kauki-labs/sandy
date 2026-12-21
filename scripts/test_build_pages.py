#!/usr/bin/env python3
"""Tests for scripts/build_pages.py."""

from __future__ import annotations

import hashlib
import http.server
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_pages  # type: ignore[import-not-found]


REPO_ROOT = Path(__file__).resolve().parent.parent
_CHART_YAML = (REPO_ROOT / "charts" / "sandyd" / "Chart.yaml").read_text(encoding="utf-8")
_VERSION_MATCH = re.search(r"^version:\s*(\S+)", _CHART_YAML, re.MULTILINE)
assert _VERSION_MATCH is not None, "charts/sandyd/Chart.yaml must declare version"
CURRENT_CHART_VERSION = _VERSION_MATCH.group(1)


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _start_static_server(root: Path) -> tuple[http.server.ThreadingHTTPServer, str]:
    handler = lambda *a, **kw: _QuietHandler(*a, directory=str(root), **kw)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


class RewriteLinksTest(unittest.TestCase):
    def test_root_readme_rewrites_chart_readme_and_repo_files(self) -> None:
        md = (
            "See [chart docs](charts/sandyd/README.md) and "
            "[license](LICENSE) and [spec](docs/overview.md#top) and "
            "[anchor](#usage) and [ext](https://example.com/x)."
        )
        out = build_pages.rewrite_links(
            md,
            repo_url="https://github.com/kauki-labs/sandy",
            source_rel="README.md",
        )
        self.assertIn("[chart docs](charts/)", out)
        self.assertIn("[license](https://github.com/kauki-labs/sandy/blob/main/LICENSE)", out)
        self.assertIn("[spec](https://github.com/kauki-labs/sandy/blob/main/docs/overview.md#top)", out)
        self.assertIn("[anchor](#usage)", out)
        self.assertIn("[ext](https://example.com/x)", out)

    def test_chart_readme_rewrites_backlink_to_root_and_preserves_index_yaml(self) -> None:
        md = "Back to [project](../../README.md) or [index](index.yaml)."
        out = build_pages.rewrite_links(
            md,
            repo_url="https://github.com/kauki-labs/sandy",
            source_rel="charts/sandyd/README.md",
        )
        self.assertIn("[project](../)", out)
        self.assertIn("[index](index.yaml)", out)

    def test_inline_code_and_fences_are_not_rewritten(self) -> None:
        md = "Use `[keep](LICENSE)` and:\n```md\n[keep](charts/sandyd/README.md)\n```\n"
        out = build_pages.rewrite_links(
            md,
            repo_url="https://github.com/kauki-labs/sandy",
            source_rel="README.md",
        )
        self.assertEqual(md, out)


class ParseIndexEntriesTest(unittest.TestCase):
    def test_extracts_sandyd_versions_urls_and_digests(self) -> None:
        index_yaml = """\
apiVersion: v1
entries:
  sandyd:
  - apiVersion: v2
    appVersion: 0.1.0
    created: "2026-12-19T00:00:00Z"
    digest: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    name: sandyd
    urls:
    - https://kauki-labs.github.io/sandy/charts/sandyd-0.1.1.tgz
    version: 0.1.1
  - apiVersion: v2
    appVersion: 0.1.0
    created: "2026-12-19T01:00:00Z"
    digest: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    name: sandyd
    urls:
    - https://kauki-labs.github.io/sandy/charts/sandyd-0.1.2.tgz
    version: 0.1.2
generated: "2026-12-19T01:00:00Z"
"""
        entries = build_pages.parse_chart_entries(index_yaml, "sandyd")
        self.assertEqual([e.version for e in entries], ["0.1.1", "0.1.2"])
        self.assertEqual(entries[0].digest, "a" * 64)
        self.assertEqual(entries[1].url, "https://kauki-labs.github.io/sandy/charts/sandyd-0.1.2.tgz")


@unittest.skipUnless(
    shutil.which("helm") and shutil.which("pandoc"),
    "helm and pandoc are required for full site build integration tests",
)
class BuildPagesIntegrationTest(unittest.TestCase):
    def test_bootstrap_build_on_404_existing_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            empty_srv_dir = tmp_path / "srv"
            empty_srv_dir.mkdir()
            server, base_http = _start_static_server(empty_srv_dir)
            try:
                out_dir = tmp_path / "_site"
                build_pages.build_site(
                    repo_root=REPO_ROOT,
                    output_dir=out_dir,
                    base_url="https://kauki-labs.github.io/sandy",
                    existing_index_url=f"{base_http}/charts/index.yaml",
                )
            finally:
                server.shutdown()
                server.server_close()

            self.assertTrue((out_dir / ".nojekyll").is_file())
            root_html = (out_dir / "index.html").read_text(encoding="utf-8")
            charts_html = (out_dir / "charts" / "index.html").read_text(encoding="utf-8")
            index_yaml = (out_dir / "charts" / "index.yaml").read_text(encoding="utf-8")

            self.assertIn('<pre class="mermaid">', root_html)
            self.assertIn('href="charts/"', root_html)
            self.assertIn('<pre class="mermaid">', charts_html)
            self.assertIn('href="../"', charts_html)
            self.assertIn(f"sandyd-{CURRENT_CHART_VERSION}.tgz", charts_html)
            self.assertIn(f"https://kauki-labs.github.io/sandy/charts/sandyd-{CURRENT_CHART_VERSION}.tgz", index_yaml)
            self.assertTrue((out_dir / "charts" / f"sandyd-{CURRENT_CHART_VERSION}.tgz").is_file())

    def test_merges_existing_older_version_and_preserves_published_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            live_dir = tmp_path / "live"
            live_charts = live_dir / "charts"
            live_charts.mkdir(parents=True)

            # Seed a synthetic published 0.1.0 chart in the simulated live site.
            old_chart = tmp_path / "old-chart"
            shutil.copytree(REPO_ROOT / "charts" / "sandyd", old_chart)
            chart_yaml = old_chart / "Chart.yaml"
            chart_yaml.write_text(
                re.sub(r"^version:\s*\S+", "version: 0.1.0", chart_yaml.read_text(encoding="utf-8"), count=1, flags=re.MULTILINE),
                encoding="utf-8",
            )
            subprocess.run(
                ["helm", "package", str(old_chart), "-d", str(live_charts)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            server, base_http = _start_static_server(live_dir)
            try:
                subprocess.run(
                    ["helm", "repo", "index", str(live_charts), "--url", f"{base_http}/charts"],
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                out_dir = tmp_path / "_site"
                build_pages.build_site(
                    repo_root=REPO_ROOT,
                    output_dir=out_dir,
                    base_url=base_http,
                    existing_index_url=f"{base_http}/charts/index.yaml",
                )
            finally:
                server.shutdown()
                server.server_close()

            self.assertTrue((out_dir / "charts" / "sandyd-0.1.0.tgz").is_file())
            self.assertTrue((out_dir / "charts" / f"sandyd-{CURRENT_CHART_VERSION}.tgz").is_file())
            merged_index = (out_dir / "charts" / "index.yaml").read_text(encoding="utf-8")
            versions = [e.version for e in build_pages.parse_chart_entries(merged_index, "sandyd")]
            self.assertIn("0.1.0", versions)
            self.assertIn(CURRENT_CHART_VERSION, versions)

    def test_preserves_already_published_current_version_immutably(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            live_dir = tmp_path / "live"
            live_charts = live_dir / "charts"
            live_charts.mkdir(parents=True)

            # Seed an existing published current-version tarball with known bytes/digest.
            published_tgz = live_charts / f"sandyd-{CURRENT_CHART_VERSION}.tgz"
            published_bytes = b"previously-published-immutable-tarball"
            published_tgz.write_bytes(published_bytes)
            published_digest = hashlib.sha256(published_bytes).hexdigest()
            server, base_http = _start_static_server(live_dir)
            try:
                (live_charts / "index.yaml").write_text(
                    f"""\
apiVersion: v1
entries:
  sandyd:
  - apiVersion: v2
    appVersion: 0.1.0
    created: "2026-12-18T12:00:00Z"
    digest: {published_digest}
    name: sandyd
    urls:
    - {base_http}/charts/sandyd-{CURRENT_CHART_VERSION}.tgz
    version: {CURRENT_CHART_VERSION}
generated: "2026-12-18T12:00:00Z"
""",
                    encoding="utf-8",
                )
                out_dir = tmp_path / "_site"
                build_pages.build_site(
                    repo_root=REPO_ROOT,
                    output_dir=out_dir,
                    base_url=base_http,
                    existing_index_url=f"{base_http}/charts/index.yaml",
                )
            finally:
                server.shutdown()
                server.server_close()

            self.assertEqual((out_dir / "charts" / f"sandyd-{CURRENT_CHART_VERSION}.tgz").read_bytes(), published_bytes)
            entries = build_pages.parse_chart_entries(
                (out_dir / "charts" / "index.yaml").read_text(encoding="utf-8"), "sandyd"
            )
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].digest, published_digest)

    def test_refuses_tampered_existing_tarball_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            live_dir = tmp_path / "live"
            live_charts = live_dir / "charts"
            live_charts.mkdir(parents=True)

            tgz = live_charts / "sandyd-0.1.0.tgz"
            tgz.write_bytes(b"tampered-bytes")
            wrong_digest = hashlib.sha256(b"original-bytes").hexdigest()
            server, base_http = _start_static_server(live_dir)
            try:
                (live_charts / "index.yaml").write_text(
                    f"""\
apiVersion: v1
entries:
  sandyd:
  - apiVersion: v2
    appVersion: 0.1.0
    created: "2026-12-19T00:00:00Z"
    digest: {wrong_digest}
    name: sandyd
    urls:
    - {base_http}/charts/sandyd-0.1.0.tgz
    version: 0.1.0
generated: "2026-12-19T00:00:00Z"
""",
                    encoding="utf-8",
                )
                with self.assertRaises(build_pages.PagesBuildError):
                    build_pages.build_site(
                        repo_root=REPO_ROOT,
                        output_dir=tmp_path / "_site",
                        base_url=base_http,
                        existing_index_url=f"{base_http}/charts/index.yaml",
                    )
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
