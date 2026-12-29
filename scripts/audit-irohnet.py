#!/usr/bin/env python3
"""Scoped RustSec vulnerability gate for the `easytier-iroh` crate.

Cross-references `cargo audit --json` against `cargo tree -p easytier-iroh`
across every supported target (plus `--target all` for host-gated build
dependencies) so advisories in unused upstream EasyTier workspace crates
(`easytier-gui`, `easytier-web`, `easytier-uptime`) do not mask real CVEs in
`irohnet`.

Exits non-zero if ANY vulnerability outside the version-pinned
`UPSTREAM_BLOCKED_ADVISORIES` map appears in `easytier-iroh`'s compiled or
build dependency graph.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

# Documented upstream-blocked advisories in `easytier-iroh`'s transitive graph.
# Each entry pins an exact version prefix so regressions in iroh's newer copies
# (`hickory-proto 0.26.*`, `curve25519-dalek 5.*`) are NEVER waived.
# Remove entries as upstream EasyTier upgrades `hickory-*` (0.26.2+) and
# `x25519-dalek` / `curve25519-dalek` (5.1.0+).
UPSTREAM_BLOCKED_ADVISORIES: dict[tuple[str, str], tuple[str, str]] = {
    # Pulled in by upstream `easytier 2.7.2`'s Magic DNS (`hickory-server 0.25.2`).
    # `irohnet` disables EasyTier Magic DNS (`accept_dns = false`) and uses our
    # zero-dependency loopback `dns` responder instead.
    ("RUSTSEC-2026-0118", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0119", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0487", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0489", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0490", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0491", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0504", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0505", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0511", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0512", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0530", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0531", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0532", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0549", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0550", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    ("RUSTSEC-2026-0551", "hickory-proto"): ("0.25.", "upstream easytier Magic DNS disabled in irohnet"),
    # Pulled in by upstream `easytier`'s `x25519-dalek 2.0.1` (AVX-512 backend).
    # `irohnet`'s own iroh 1.7.0 / ed25519-dalek 3.0.0 crypto runs on patched 5.1.0.
    ("RUSTSEC-2026-0620", "curve25519-dalek"): ("4.", "upstream easytier x25519-dalek 2.0; irohnet uses 5.1.0"),
}


SUPPORTED_TARGETS: tuple[str, ...] = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "powerpc64le-unknown-linux-gnu",
    # `all` captures platform-gated build-dependencies (e.g. Windows build.rs crates)
    # even when CI runs this audit on Linux.
    "all",
)


def get_irohnet_packages() -> set[tuple[str, str]]:
    pkgs: set[tuple[str, str]] = set()
    for target in SUPPORTED_TARGETS:
        out = subprocess.check_output(
            [
                "cargo",
                "tree",
                "-p",
                "easytier-iroh",
                "--target",
                target,
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            text=True,
        )
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                pkgs.add((parts[0], parts[1].lstrip("v")))
    return pkgs


def run_cargo_audit() -> list[dict]:
    cmd = ["cargo", "audit", "--json"]
    if "--no-fetch" in sys.argv[1:]:
        cmd.append("--no-fetch")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if not proc.stdout.strip():
        sys.stderr.write(proc.stderr or "cargo audit produced no JSON output\n")
        sys.exit(2)
    data = json.loads(proc.stdout)
    return data.get("vulnerabilities", {}).get("list", [])


def main() -> int:
    iroh_pkgs = get_irohnet_packages()
    vulns = run_cargo_audit()

    unexpected: list[dict] = []
    documented: list[tuple[dict, str]] = []
    outside: list[dict] = []

    for v in vulns:
        pkg = (v["package"]["name"], v["package"]["version"])
        adv_id = v["advisory"]["id"]
        if pkg not in iroh_pkgs:
            outside.append(v)
            continue
        waiver = UPSTREAM_BLOCKED_ADVISORIES.get((adv_id, pkg[0]))
        if waiver is not None and pkg[1].startswith(waiver[0]):
            documented.append((v, waiver[1]))
        else:
            unexpected.append(v)

    lines: list[str] = [
        "## `easytier-iroh` RustSec Advisory Audit",
        "",
        f"- **Actionable vulnerabilities in `easytier-iroh`:** {len(unexpected)}",
        f"- **Documented upstream-blocked advisories in `easytier-iroh`:** {len(documented)}",
        f"- **Advisories only in unused EasyTier workspace crates (`gui`/`web`/`uptime`):** {len(outside)}",
        "",
    ]

    if unexpected:
        lines.append("### Actionable Vulnerabilities (CI FAIL)")
        lines.append("")
        lines.append("| Advisory | Crate | Version | Title |")
        lines.append("|---|---|---|---|")
        for v in unexpected:
            lines.append(
                f"| `{v['advisory']['id']}` | `{v['package']['name']}` | `{v['package']['version']}` | {v['advisory']['title']} |"
            )
        lines.append("")

    if documented:
        lines.append("<details><summary>Documented upstream-blocked advisories</summary>")
        lines.append("")
        lines.append("| Advisory | Crate | Version | Rationale |")
        lines.append("|---|---|---|---|")
        for v, reason in documented:
            lines.append(
                f"| `{v['advisory']['id']}` | `{v['package']['name']}` | `{v['package']['version']}` | {reason} |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")

    if outside:
        lines.append("<details><summary>Advisories outside easytier-iroh dependency graph</summary>")
        lines.append("")
        lines.append("| Advisory | Crate | Version | Title |")
        lines.append("|---|---|---|---|")
        for v in outside:
            lines.append(
                f"| `{v['advisory']['id']}` | `{v['package']['name']}` | `{v['package']['version']}` | {v['advisory']['title']} |"
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")

    report = "\n".join(lines)
    print(report)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(report + "\n")

    if unexpected:
        print(
            f"ERROR: {len(unexpected)} actionable vulnerability(ies) found in easytier-iroh!",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
