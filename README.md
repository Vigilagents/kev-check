# kevcheck

Which of your container images carry a vulnerability that is **known to be exploited**?

A scan returns thousands of findings. `kevcheck` scans with [Trivy](https://trivy.dev) and keeps only the ones in
CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

One Python file, standard library only. Needs `trivy`, plus `kubectl` for `--cluster`.

```bash
python3 kevcheck.py nginx:1.25.1
```

```bash
python3 kevcheck.py --cluster
```

`--cluster` reads the pods of your current `kubectl` context (read-only) and scans each image once.

| Option | What it does |
|---|---|
| `-n shop` | with `--cluster`, only one namespace |
| `--vex file.json` | skip what you have already decided ([how OpenVEX works](https://vigilagents.dev/blog/openvex-explained-record-why-a-cve-does-not-affect-you)) |
| `--json` | machine-readable output |
| `--fail` | exit 1 when something is found, to stop a CI pipeline |
| `--kev-file` | use a local copy of the catalog |

Exit codes: `0` done, `1` found with `--fail`, `2` at least one image could not be scanned. An image that was not
scanned is never reported as clean.

## What to do with a hit

Not being in KEV does not mean safe, and being in KEV does not mean reachable in your setup. See
[How to prioritize Kubernetes CVEs: KEV, EPSS and reachability](https://vigilagents.dev/blog/prioritize-kubernetes-cves-kev-epss-reachability).

Built by [Vigil](https://vigilagents.dev), AI agents that triage vulnerabilities and open the fix as a pull request.

## License

MIT
