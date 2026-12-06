"""Smoke tests for an installation with only the public deployment snapshots."""

import gzip
import hashlib
import json
import os
import sqlite3
import subprocess
import struct
import textwrap
import tempfile
import unittest
from contextlib import closing
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app import create_app
from backend.config import APP_ROOT, BUNDLE_DATA, Settings, load_or_create_keys
from backend.registry_loader import PRIVATE_ARCHIVE
from backend.verdict_engine import verify_oracle_envelope


def json_tree(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from json_tree(child)
    elif isinstance(value, list):
        for child in value:
            yield from json_tree(child)


class PublicArtifactsTests(unittest.TestCase):
    def test_migration_seed_and_og_card_are_packaged_and_offline_ui_runs_in_ci(self):
        dockerfile = (APP_ROOT / "Dockerfile").read_text()
        dockerignore = (APP_ROOT / ".dockerignore").read_text()
        for name in ("docs/api/migration-tracker.json", "frontend/og-card.png"):
            self.assertIn(f"COPY {name} {name}", dockerfile)
            self.assertIn(f"!{name}", dockerignore)
        self.assertGreater(dockerignore.index("!frontend/og-card.png"), dockerignore.index("**/*.png"))
        ci = (APP_ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("node tests/test_live_wakeup_ui.js && node tests/test_economic_risk_ui.js && node tests/test_migration_ui.js", ci)

    def test_pages_workflows_configure_artifact_and_retry_failed_deploy(self):
        workflows = APP_ROOT / ".github/workflows"
        heartbeat = (workflows / "canary-heartbeat.yml").read_text()
        self.assertIn("  build:\n    runs-on: ubuntu-latest", heartbeat)
        self.assertIn("  deploy:\n    needs: build", heartbeat)
        for path in ("canary-heartbeat.yml", "scheduled-sweep.yml"):
            with self.subTest(workflow=path):
                workflow = (workflows / path).read_text()
                self.assertLess(workflow.index("actions/configure-pages@v5"),
                                workflow.index("actions/upload-pages-artifact@v3"))
                self.assertIn("id: deploy\n        continue-on-error: true", workflow)
                self.assertIn("if: steps.deploy.outcome != 'success'\n        run: sleep 15", workflow)
                self.assertIn("id: deploy_retry\n        if: steps.deploy.outcome != 'success'", workflow)
                self.assertIn("steps.deploy.outputs.page_url || steps.deploy_retry.outputs.page_url", workflow)

    def test_scheduled_sweep_pulls_before_scan_and_retries_conflicting_push(self):
        workflow = (APP_ROOT / ".github/workflows/scheduled-sweep.yml").read_text()
        self.assertLess(workflow.index("git pull --ff-only origin main"),
                        workflow.index("python scripts/live_canary_sweep.py"))
        command = workflow.split("      - name: Commit and reconcile heartbeat\n        run: |\n")[1]
        command = textwrap.dedent(command.split("      - run:")[0])
        # Exercise the actual workflow shell block with fake git and sleep,
        # including a rejected first push. No git remote or network is used.
        fake = """
set -e
GITHUB_REF_NAME=main
GITHUB_REF=refs/heads/main
pushes=0
git() {
    printf '%s\n' "$*"
    case "$1" in
        diff) return 1 ;;
        push) pushes=$((pushes + 1)); [ "$pushes" -ge 2 ] ;;
        *) return 0 ;;
    esac
}
sleep() { :; }
"""
        result = subprocess.run(["bash", "-c", fake + command], capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.count("pull --rebase -X theirs origin main"), 2)
        self.assertEqual(result.stdout.count("push origin HEAD:refs/heads/main"), 2)

    def test_tier_4b_public_artifacts_only_publish_totals(self):
        registry = BUNDLE_DATA / "registry"
        summary_path = registry / "tier4_stealth_ladder.summary.json"
        summary = json.loads(summary_path.read_bytes())
        self.assertEqual(set(summary), {
            "tier", "subtier", "label", "count", "total_btc", "total_usd", "status", "redacted",
        })
        self.assertEqual((summary["tier"], summary["subtier"], summary["count"]), ("4", "4B", 2000))
        self.assertIs(summary["redacted"], True)
        manifest = json.loads((registry / "manifest.json").read_bytes())
        self.assertNotIn(PRIVATE_ARCHIVE, manifest["files"])
        self.assertEqual(manifest["files"][summary_path.name], hashlib.sha256(summary_path.read_bytes()).hexdigest())
        manifest_group = manifest["tiers"]["4"]["subtiers"]["4B"]
        self.assertEqual(set(manifest_group), {"btc_balance", "count", "name", "unknown_balances", "usd_value_ref"})
        self.assertEqual(manifest_group["name"], summary["label"])

        api = APP_ROOT / "docs" / "api"
        withheld = json.loads((api / "tiers/4B.json").read_bytes())
        self.assertEqual(set(withheld), {"tier", "redacted", "total", "items", "note"})
        self.assertEqual((withheld["tier"], withheld["redacted"], withheld["total"], withheld["items"]),
                         ("4B", True, 2000, []))

        selection_keys = {
            "campaign_exclusion_count", "captured_principal_btc", "cells", "exchange_exclusion_count",
            "former_4b_p2pk_excluded_from_5a", "newer_selected", "pre_630000_eligible_after_puzzles",
            "pre_630000_selected",
            "reused_v1_addresses", "rung", "selection",
        }
        for path in api.rglob("*.json"):
            with self.subTest(path=path.relative_to(api)):
                payload = json.loads(path.read_bytes())
                for item in json_tree(payload):
                    self.assertTrue(selection_keys.isdisjoint(item))
                    if "4B" in (item.get("tier"), item.get("subtier")):
                        keys = {"subtier", "count", "redacted", "tier", "total", "items", "note"}
                        self.assertLessEqual(item.keys(), keys)
                        self.assertIs(item["redacted"], True)
                if path.name == "notable_lookup.json":
                    self.assertTrue(all("4B" not in row[1:3] for row in payload))
        for path in (APP_ROOT / "docs").rglob("*"):
            if path.is_file():
                self.assertFalse(any(key.encode() in path.read_bytes() for key in selection_keys - {"cells", "rung", "selection"}), path)

        for path in registry.glob("*.jsonl.gz"):
            self.assertNotEqual(path.name, PRIVATE_ARCHIVE)
            with gzip.open(path, "rt", encoding="utf-8") as stream:
                for line in stream:
                    record = json.loads(line)
                    self.assertNotEqual(record.get("subtier"), "4B", path.name)
                    for item in json_tree(record):
                        self.assertTrue(selection_keys.isdisjoint(item), path.name)
        for path in registry.glob("*.json"):
            if path in {summary_path, registry / "manifest.json"}:
                continue
            for item in json_tree(json.loads(path.read_bytes())):
                self.assertNotEqual(item.get("subtier"), "4B", path.name)
                self.assertTrue(selection_keys.isdisjoint(item), path.name)

    def test_pages_asset_versions_and_event_signatures(self):
        docs = APP_ROOT / "docs"
        html = (docs / "index.html").read_text()
        self.assertIn('id="tab-migration"', html)
        self.assertIn('id="migration"', html)
        for name in ("styles.css", "app.js"):
            version = hashlib.sha256((docs / name).read_bytes()).hexdigest()[:8]
            self.assertIn(f"./{name}?v={version}", html)
        pages = "https://jconorgrogan.github.io/crypto-canary/"
        self.assertIn(f'<link rel="canonical" href="{pages}">', html)
        self.assertIn('<meta name="twitter:creator" content="@jconorgrogan">', html)
        card = (docs / "og-card.png").read_bytes()
        self.assertEqual(card[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(card[12:16], b"IHDR")
        self.assertEqual(struct.unpack(">II", card[16:24]), (1200, 630))
        self.assertLess(len(card), 160_000)
        version = hashlib.sha256(card).hexdigest()[:8]
        self.assertIn(f'<meta property="og:image" content="{pages}og-card.png?v={version}">', html)
        self.assertIn(f'<meta name="twitter:image" content="{pages}og-card.png?v={version}">', html)
        metrics = (docs / "metrics.html").read_text()
        self.assertIn(f'<link rel="canonical" href="{pages}metrics.html">', metrics)
        for name in ("styles.css", "metrics.js"):
            version = hashlib.sha256((docs / name).read_bytes()).hexdigest()[:8]
            self.assertIn(f"./{name}?v={version}", metrics)
        self.assertIn("window.__CANARY_STATIC__ = true", metrics)
        self.assertIn('href="./metrics.html"', html)
        self.assertIn("Registry checks stay in this browser.", html)
        from backend.metrics import validate_checkpoint
        validate_checkpoint(json.loads((docs / "api/site-metrics.json").read_bytes()))
        self.assertLess(sum(p.stat().st_size for p in docs.rglob("*") if p.is_file()), 3_000_000)
        for name in ("favicon.svg", "og-card.png", "metrics.js"):
            self.assertEqual((docs / name).read_bytes(), (APP_ROOT / "frontend" / name).read_bytes())
        key = json.loads((docs / "api/oracle/pubkey.json").read_bytes())
        events = json.loads((docs / "api/events.json").read_bytes())
        self.assertTrue(events)
        for event in events:
            self.assertEqual(event["oracle"]["key_id"], key["key_id"])
            self.assertTrue(verify_oracle_envelope(event, key["public_key_b64"]), event["id"])


class BundleDeployTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runtime = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        missing = cls.runtime / "missing_sibling"
        with (patch.dict(os.environ, {"CANARY_DATA_DIR": str(cls.runtime)}, clear=True),
              patch("backend.config.LOCAL_REGISTRY", missing),
              patch("backend.config.LOCAL_EXPOSURE", missing)):
            cls.settings = Settings()
            cls.client = cls.enterClassContext(TestClient(create_app(cls.settings)))

    def get(self, path, **params):
        response = self.client.get(path, params=params)
        self.assertEqual(response.status_code, 200, path)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        return response

    def test_bundle_and_database_exclude_private_membership(self):
        self.assertEqual(self.settings.registry_dir, BUNDLE_DATA / "registry")
        self.assertEqual(self.settings.data_dir, self.runtime)
        with (patch.dict(os.environ, clear=True),
              patch("backend.config.LOCAL_EXPOSURE", self.runtime / "missing_sibling")):
            for name in ("p11_addresses_path", "p11_metrics_path", "btc_census_path",
                         "lost_eth_path", "lost_eth_audit_path"):
                self.assertEqual(getattr(self.settings, name).resolve().parent, BUNDLE_DATA)
        self.assertEqual(list(BUNDLE_DATA.rglob("tier4_stealth_ladder.jsonl.gz")), [])
        self.assertLess(sum(p.stat().st_size for p in BUNDLE_DATA.rglob("*") if p.is_file()), 10_500_000)
        with closing(sqlite3.connect(self.settings.canary_index_path)) as db:
            self.assertEqual(db.execute("""
                SELECT COUNT(*) FROM canary_addresses WHERE is_private OR subtier = '4B'
            """).fetchone()[0], 0)
            self.assertEqual(db.execute("""
                SELECT COUNT(*) FROM canary_addresses WHERE tier = '7' AND subtier = '7A'
            """).fetchone()[0], 117423)

    def test_public_routes(self):
        page = self.get("/")
        self.assertEqual(page.headers["cache-control"], "no-cache")
        self.assertIn("Checking…", page.text)
        for asset in ("styles.css", "app.js"):
            version = hashlib.sha256(self.get(f"/static/{asset}").content).hexdigest()[:8]
            self.assertIn(f"/static/{asset}?v={version}", page.text)
        self.assertIn('<link rel="canonical" href="https://crypto-canary.onrender.com/">', page.text)
        card = self.get("/static/og-card.png?v=check")
        self.assertEqual(card.headers["content-type"], "image/png")
        self.assertEqual(card.content, (APP_ROOT / "frontend/og-card.png").read_bytes())
        metrics = self.get("/metrics")
        self.assertIn('<link rel="canonical" href="https://crypto-canary.onrender.com/metrics">', metrics.text)
        for asset in ("styles.css", "metrics.js"):
            version = hashlib.sha256(self.get(f"/static/{asset}").content).hexdigest()[:8]
            self.assertIn(f"/static/{asset}?v={version}", metrics.text)
        self.assertIn('href="/metrics"', page.text)
        self.assertTrue(self.get("/api/health").json()["ok"])
        status = json.loads(self.get("/api/status").content, parse_float=Decimal)
        tiers = {tier["tier"]: tier for tier in status["tiers"]}
        withheld = next(sub for sub in tiers["4"]["subtiers"] if sub["subtier"] == "4B")
        self.assertEqual((withheld["count"], withheld["btc"], withheld["redacted"]),
                         (2000, Decimal("426834.23623327"), True))
        self.assertEqual(tiers["7"]["count"], 117423)
        exposure = self.get("/api/exposure").json()
        self.assertEqual(exposure["global_summary"]["exposed_addresses_ge1btc"], 151742)
        self.assertEqual(self.get("/api/recent-pulse").json()["hours"]["source"], "audit_snapshot")
        self.assertEqual(self.get("/api/tiers/7").json()["total"], 117423)
        withheld = self.get("/api/tiers/4B").json()
        self.assertEqual((withheld["redacted"], withheld["total"], withheld["items"]), (True, 2000, []))
        for query, address, tier in (
            ("34xp4v", "34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo", "7"),
            ("0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9",
             "0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9", "ETH-1"),
        ):
            with self.subTest(tier=tier):
                matches = self.get("/api/lookup", q=query).json()["matches"]
                self.assertIn((address, tier), {(item["address"], item["tier"]) for item in matches})
        self.assertEqual(self.get("/sw.js").headers["Service-Worker-Allowed"], "/")

    def test_stateless_signing_identity(self):
        keys_json = self.settings.keys_path.read_text()
        unused_keys_path = self.runtime / "stateless" / "keys.json"
        with patch.dict(os.environ, CANARY_KEYS_JSON=keys_json):
            self.assertEqual(load_or_create_keys(unused_keys_path), self.client.app.state.keys)
            self.assertFalse(unused_keys_path.exists())
