#!/usr/bin/env python3
"""kevcheck: which of your container images carry a known-exploited vulnerability (CISA KEV)?

Scans images with Trivy and keeps only the findings listed in CISA's Known Exploited Vulnerabilities
catalog. Python standard library only; needs `trivy`, and `kubectl` for --cluster.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.request

FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def load_kev(path: str | None = None) -> dict:
    """CVE id -> catalog entry. Reads a local copy, or downloads the feed."""
    if path:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    else:
        try:
            with urllib.request.urlopen(FEED, timeout=60) as r:
                data = json.load(r)
        except OSError:  # e.g. a python.org install on macOS without CA certificates
            data = json.loads(subprocess.run(["curl", "-fsSL", "--max-time", "60", FEED],
                                             check=True, capture_output=True, text=True).stdout)
    return {v["cveID"]: v for v in data["vulnerabilities"]}


def cluster_images(namespace: str | None = None) -> dict:
    """image -> sorted namespaces that run it, from the current kubectl context."""
    cmd = ["kubectl", "get", "pods", "-o", "json"] + (["-n", namespace] if namespace else ["-A"])
    pods = json.loads(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)
    images: dict[str, set] = {}
    for pod in pods["items"]:
        for c in pod["spec"].get("containers", []) + pod["spec"].get("initContainers", []):
            images.setdefault(c["image"], set()).add(pod["metadata"]["namespace"])
    return {i: sorted(n) for i, n in sorted(images.items())}


def scan(image: str, vex: list[str]) -> dict:
    cmd = ["trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln"]
    for v in vex:
        cmd += ["--vex", v]
    p = subprocess.run(cmd + ["--", image], capture_output=True, text=True)
    if p.returncode:
        lines = p.stderr.strip().splitlines()
        raise RuntimeError(lines[-1] if lines else f"trivy exited {p.returncode}")
    return json.loads(p.stdout)


def matches(report: dict, kev: dict) -> list[dict]:
    found = {}
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            entry = kev.get(v["VulnerabilityID"])
            if entry:
                found[(v["VulnerabilityID"], v["PkgName"])] = {
                    "cve": v["VulnerabilityID"], "package": v["PkgName"],
                    "installed": v.get("InstalledVersion", ""), "fixed": v.get("FixedVersion", ""),
                    "added": entry.get("dateAdded", ""),
                    "ransomware": entry.get("knownRansomwareCampaignUse") == "Known"}
    return [found[k] for k in sorted(found)]


def report_text(results: list[dict]) -> str:
    out = []
    for r in results:
        if r["error"]:
            out.append(f"{r['image']}: NOT SCANNED: {r['error']}")
            continue
        if not r["findings"]:
            continue
        where = f"  (namespaces: {', '.join(r['namespaces'])})" if r["namespaces"] else ""
        out.append(f"{r['image']}{where}")
        for f in r["findings"]:
            fix = f"fixed in {f['fixed']}" if f["fixed"] else "no fix yet"
            flag = "  [used by ransomware]" if f["ransomware"] else ""
            out.append(f"  {f['cve']}  {f['package']} {f['installed']}  ({fix}, in KEV since {f['added']}){flag}")
    hit = sum(1 for r in results if r["findings"])
    bad = sum(1 for r in results if r["error"])
    out.append(f"{len(results)} image(s), {hit} with known-exploited vulnerabilities, {bad} not scanned")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kevcheck", description=__doc__.splitlines()[0])
    ap.add_argument("images", nargs="*", help="container images to scan")
    ap.add_argument("--cluster", action="store_true", help="scan every image running in the current kubectl context")
    ap.add_argument("-n", "--namespace", help="with --cluster: only this namespace")
    ap.add_argument("--vex", action="append", default=[], help="VEX document passed to Trivy (repeatable)")
    ap.add_argument("--kev-file", help="use a local copy of the KEV JSON")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--fail", action="store_true", help="exit 1 when something is found (for CI)")
    a = ap.parse_args(argv)
    if a.cluster == bool(a.images):
        ap.error("give either images or --cluster")

    images = cluster_images(a.namespace) if a.cluster else {i: [] for i in a.images}
    kev = load_kev(a.kev_file)
    results = []
    for n, (image, namespaces) in enumerate(images.items(), 1):
        print(f"[{n}/{len(images)}] {image}", file=sys.stderr, flush=True)
        r = {"image": image, "namespaces": namespaces, "findings": [], "error": None}
        try:
            r["findings"] = matches(scan(image, a.vex), kev)
        except (RuntimeError, ValueError, OSError) as e:
            r["error"] = str(e)
        results.append(r)

    print(json.dumps(results, indent=2) if a.json else report_text(results))
    if any(r["error"] for r in results):
        return 2  # never report a clean run when something was not looked at
    return 1 if a.fail and any(r["findings"] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
