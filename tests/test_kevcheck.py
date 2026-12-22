import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import kevcheck  # noqa: E402

FAKE_TRIVY = """#!/usr/bin/env python3
import json, sys
image = sys.argv[-1]
if image == "registry.example.com/broken:1":
    sys.exit("image not found")
vulns = [] if image.startswith("redis") else [
    {"VulnerabilityID": "CVE-2000-0001", "PkgName": "libdemo", "InstalledVersion": "1.0", "FixedVersion": "1.1"},
    {"VulnerabilityID": "CVE-2000-9999", "PkgName": "libother", "InstalledVersion": "2.0"}]
print(json.dumps({"Results": [{"Vulnerabilities": vulns}]}))
"""
FAKE_KUBECTL = """#!/usr/bin/env python3
import json
print(json.dumps({"items": [{"metadata": {"namespace": "shop"}, "spec": {"containers": [{"image": "nginx:1"}],
                                                                  "initContainers": [{"image": "redis:7"}]}}]}))
"""
KEV = {"vulnerabilities": [{"cveID": "CVE-2000-0001", "dateAdded": "2000-01-02", "knownRansomwareCampaignUse": "Known"}]}


class KevCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        for name, body in (("trivy", FAKE_TRIVY), ("kubectl", FAKE_KUBECTL)):
            (d / name).write_text(body)
            (d / name).chmod(0o755)
        (d / "kev.json").write_text(json.dumps(KEV))
        self.kev = str(d / "kev.json")
        self.path = os.environ["PATH"]
        os.environ["PATH"] = f"{d}{os.pathsep}{self.path}"

    def tearDown(self):
        os.environ["PATH"] = self.path
        self.tmp.cleanup()

    def run_tool(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = kevcheck.main(list(args) + ["--kev-file", self.kev])
        return code, out.getvalue()

    def test_only_kev_findings_are_reported(self):
        code, out = self.run_tool("nginx:1", "--fail")
        self.assertEqual(code, 1)
        self.assertIn("CVE-2000-0001", out)
        self.assertIn("used by ransomware", out)
        self.assertNotIn("CVE-2000-9999", out)

    def test_clean_image(self):
        self.assertEqual(self.run_tool("redis:7", "--fail")[0], 0)

    def test_a_failed_scan_is_never_clean(self):
        code, out = self.run_tool("redis:7", "registry.example.com/broken:1")
        self.assertEqual(code, 2)
        self.assertIn("NOT SCANNED", out)

    def test_cluster(self):
        code, out = self.run_tool("--cluster", "--json")
        self.assertEqual(code, 0)
        self.assertEqual([(r["image"], r["namespaces"]) for r in json.loads(out)],
                         [("nginx:1", ["shop"]), ("redis:7", ["shop"])])


if __name__ == "__main__":
    unittest.main()
