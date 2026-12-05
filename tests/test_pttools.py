"""Testes do pttools. A parte de disco usa fcntl e roda no Kali ou no WSL.

    PYTHONPATH=src python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from pttools.cvss4 import format_cvss, score  # noqa: E402
from pttools.models import Finding, ValidationError  # noqa: E402
from pttools.notion import (AUTH_ERROR, BLOCKED, FORBIDDEN,  # noqa: E402
                            classify_api_failure)

try:
    from pttools.config import Paths
    from pttools.store import Store, read_jsonl
    HAS_STORE = True
except ModuleNotFoundError:
    HAS_STORE = False


# Vetores conferidos contra o calculador de referência do FIRST.
_CVSS_CASES = {
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.3,
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": 10.0,
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:A/MSI:S": 7.8,
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N": 0.0,
    "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 8.7,
}


class CvssTests(unittest.TestCase):
    def test_scores_match_first(self):
        for vector, expected in _CVSS_CASES.items():
            self.assertEqual(score(vector), expected, vector)

    def test_format_includes_score(self):
        text = format_cvss(_vector())
        self.assertIn("9.3", text)
        self.assertTrue(text.startswith("CVSS:4.0/"))

    def test_v3_is_rejected(self):
        finding = Finding(
            id="F-0001", track="interno-ad", title="t", severity="Alta",
            cvss_v4="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
        with self.assertRaises(ValidationError):
            finding.validate()

    def test_v4_is_accepted(self):
        finding = Finding(
            id="F-0001", track="interno-ad", title="t", severity="Alta",
            cvss_v4=_vector(),
        )
        finding.validate()

    def test_hash_ignores_timestamps(self):
        finding = Finding(
            id="F-0001", track="interno-ad", title="LDAP signing",
            severity="Alta",
        )
        first = finding.content_hash()
        finding.updated_at = "1999-01-01T00:00:00-03:00"
        finding.created_at = "1998-01-01T00:00:00-03:00"
        self.assertEqual(first, finding.content_hash())
        finding.title = "outro"
        self.assertNotEqual(first, finding.content_hash())


class NotionProbeTests(unittest.TestCase):
    def test_403_from_api_is_forbidden(self):
        body = '{"object":"error","status":403,"code":"restricted_resource"}'
        msg = f"HTTP 403 em GET /users/me: {body}"
        self.assertEqual(classify_api_failure(msg), FORBIDDEN)

    def test_403_without_api_body_is_blocked(self):
        msg = "HTTP 403 em GET /users/me: <html>FortiGate</html>"
        self.assertEqual(classify_api_failure(msg), BLOCKED)

    def test_407_is_blocked(self):
        self.assertEqual(classify_api_failure("HTTP 407 em GET /users/me: proxy"), BLOCKED)

    def test_401_is_auth_error(self):
        self.assertEqual(classify_api_failure("HTTP 401 em GET /users/me: {}"), AUTH_ERROR)


def _vector() -> str:
    return "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


@unittest.skipUnless(HAS_STORE, "fcntl ausente (rode no Kali ou no WSL)")
class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.env = os.environ.copy()
        self.env.update({
            "PT_HOME": str(self.root / "home"),
            "PT_WORKDIR": str(self.root / "work"),
            "PT_SECRETS": str(self.root / "secrets.env"),
            "PT_AUTOSYNC": "0",
            "PYTHONPATH": str(REPO / "src"),
        })
        (self.root / "secrets.env").write_text("", encoding="utf-8")
        (self.root / "home").mkdir()
        (self.root / "work").mkdir()
        # O processo de teste também lê PT_* ao usar Store direto.
        self._saved = {k: os.environ.get(k) for k in
                       ("PT_HOME", "PT_WORKDIR", "PT_SECRETS", "PT_AUTOSYNC")}
        os.environ.update({k: self.env[k] for k in self._saved})

    def tearDown(self):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "pttools.ptstate", *args],
            env=self.env, capture_output=True, text=True,
        )

    def test_init_refuses_duplicate_and_force_keeps_findings(self):
        first = self.run_cli(
            "init", "--coop", "COOP", "--ciclo", "2026-12",
            "--tracks", "interno-ad", "--scope", "10.0.0.0/24",
        )
        self.assertEqual(first.returncode, 0, first.stderr)
        eng_path = self.root / "work" / "COOP-2026-12" / "engagement.json"
        data = json.loads(eng_path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], 1)
        data["notion_page_id"] = "page-antiga"
        data["created_at"] = "2020-01-01T00:00:00-03:00"
        eng_path.write_text(json.dumps(data), encoding="utf-8")

        added = self.run_cli(
            "finding", "add", "--track", "interno-ad", "--sev", "Alta",
            "--title", "LDAP signing ausente", "--cvss", _vector(),
            "--comando", "nxc smb 10.0.0.10",
        )
        self.assertEqual(added.returncode, 0, added.stderr)
        report = (self.root / "work" / "COOP-2026-12" / "relatorio.md").read_text(encoding="utf-8")
        self.assertIn("LDAP signing ausente", report)
        self.assertIn("9.3", report)

        again = self.run_cli(
            "init", "--coop", "COOP", "--ciclo", "2026-12", "--tracks", "interno-ad",
        )
        self.assertNotEqual(again.returncode, 0)
        self.assertIn("já existe", again.stderr + again.stdout)

        forced = self.run_cli(
            "init", "--coop", "COOP", "--ciclo", "2026-12",
            "--tracks", "interno-ad", "--scope", "10.2.0.0/24", "--force",
        )
        self.assertEqual(forced.returncode, 0, forced.stderr)
        self.assertIn("regravado", forced.stdout)
        data = json.loads(eng_path.read_text(encoding="utf-8"))
        self.assertEqual(data["notion_page_id"], "page-antiga")
        self.assertTrue(data["created_at"].startswith("2020-01-01"))
        state = json.loads((self.root / "work" / "COOP-2026-12" / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["counts"]["findings_total"], 1)

    def test_host_merge_and_commands(self):
        self.run_cli("init", "--coop", "COOP", "--ciclo", "2026-12", "--tracks", "interno-ad")
        self.run_cli("host", "add", "10.0.0.10", "--hostname", "DC01", "--roles", "DC,LDAP")
        second = self.run_cli("host", "add", "10.0.0.10", "--os", "Windows Server 2019")
        self.assertEqual(second.returncode, 0, second.stderr)
        state = json.loads((self.root / "work" / "COOP-2026-12" / "state.json").read_text(encoding="utf-8"))
        host = state["hosts"][0]
        self.assertEqual(host["hostname"], "DC01")
        self.assertEqual(host["os"], "Windows Server 2019")
        self.assertEqual(host["roles"], ["DC", "LDAP"])

        shown = self.run_cli(
            "finding", "add", "--track", "interno-ad", "--sev", "Baixa",
            "--title", "SMBv1", "--cvss", _vector(),
        )
        self.assertEqual(shown.returncode, 0, shown.stderr)
        show = self.run_cli("finding", "show", "F-0001")
        self.assertIn("SMBv1", show.stdout)
        self.assertIn("9.3", show.stdout)
        exported = self.run_cli("export", "--finding", "F-0001", "--json")
        payload = json.loads(exported.stdout)
        self.assertEqual(payload["cvss_score"], 9.3)

        todo = self.run_cli("todo", "add", "--track", "interno-ad", "Kerberoast")
        self.assertIn("T-0001", todo.stdout)
        updated = self.run_cli("todo", "set", "T-0001", "--status", "em andamento")
        self.assertEqual(updated.returncode, 0, updated.stderr)
        self.assertIn("em andamento", updated.stdout)

        listed = self.run_cli("engagements")
        self.assertIn("COOP-2026-12", listed.stdout)
        self.assertIn("*", listed.stdout)

    def test_secret_warning_does_not_block(self):
        self.run_cli("init", "--coop", "COOP", "--ciclo", "2026-12", "--tracks", "interno-ad")
        warned = self.run_cli(
            "finding", "add", "--track", "interno-ad", "--sev", "Alta",
            "--title", "com senha", "--comando", "nxc smb 10.0.0.10 -u user -p Senha123",
        )
        self.assertEqual(warned.returncode, 0, warned.stderr)
        self.assertIn("possível segredo", warned.stderr)
        clean = self.run_cli(
            "finding", "add", "--track", "interno-ad", "--sev", "Baixa",
            "--title", "sem senha", "--comando", "nxc smb 10.0.0.10 -u user -k",
        )
        self.assertNotIn("possível segredo", clean.stderr)

    def test_truncated_jsonl_keeps_previous_finding(self):
        self.run_cli("init", "--coop", "COOP", "--ciclo", "2026-12", "--tracks", "interno-ad")
        self.run_cli(
            "finding", "add", "--track", "interno-ad", "--sev", "Alta",
            "--title", "intacto",
        )
        path = self.root / "work" / "COOP-2026-12" / "findings.jsonl"
        with path.open("a", encoding="utf-8") as fh:
            fh.write('{"id": "F-0002", "title": "cor')
        rows = read_jsonl(path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "intacto")

    def test_reconcile_does_not_touch_notion_without_publish(self):
        self.run_cli("init", "--coop", "COOP", "--ciclo", "2026-12", "--tracks", "interno-ad")
        self.run_cli(
            "finding", "add", "--track", "interno-ad", "--sev", "Alta",
            "--title", "ainda em revisão",
        )
        from pttools.ptsync import reconcile
        store = Store(Paths(self.root / "work" / "COOP-2026-12"))
        self.assertEqual(reconcile(store, verbose=False), 0)
        self.assertFalse(store.p.notion_map.is_file())

    def test_sequential_and_concurrent_ids(self):
        self.run_cli("init", "--coop", "COOP", "--ciclo", "2026-12", "--tracks", "interno-ad")
        store = Store(Paths(self.root / "work" / "COOP-2026-12"))
        ids = []

        def add(n):
            finding = Finding(id="", track="interno-ad", title=f"t{n}", severity="Baixa")
            ids.append(store.add_finding(finding).id)

        threads = [threading.Thread(target=add, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(ids), [f"F-{i:04d}" for i in range(1, 9)])


if __name__ == "__main__":
    unittest.main()
