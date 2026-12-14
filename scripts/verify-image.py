#!/usr/bin/env python3
"""Verify that a Fackel Docker image can actually run every tool it ships.

Run **inside** the image (CI does this after building)::

    docker run --rm -v ./scripts:/scripts:ro --entrypoint python fackel \
        /scripts/verify-image.py --mode full

``shutil.which`` alone is not enough: a binary can be on PATH and still fail
(missing hexdump for testssl.sh, a Python ``httpx`` script shadowing the
ProjectDiscovery binary, ...).  Each tool is therefore *executed* with a
harmless flag and its exit status checked.

Exit status is non-zero when any check fails.  When you add a tool, add it to
``PROBES`` (a unit test fails otherwise) and to the ``Dockerfile``.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class Probe:
    """How to prove a binary works: the argv tail and whether rc != 0 is fine."""

    args: tuple[str, ...]
    ok_codes: tuple[int, ...] = (0,)


# Binaries installed in every image (INSTALL_MODE=minimal and full).
CORE = ("nmap", "whois", "subfinder", "naabu", "nuclei", "httpx", "katana", "dnsx")

# One entry per binary Fackel can invoke: ``TOOL_BINARIES`` values + httpx + whois.
PROBES: dict[str, Probe] = {
    "nmap": Probe(("--version",)),
    "whois": Probe(("--version",)),
    "subfinder": Probe(("-version",)),
    "naabu": Probe(("-version",)),
    "nuclei": Probe(("-version",)),
    "httpx": Probe(("-version",)),
    "katana": Probe(("-version",)),
    "dnsx": Probe(("-version",)),
    "gau": Probe(("--version",)),
    "dalfox": Probe(("version",)),
    "amass": Probe(("-version",)),
    "subzy": Probe(("version",)),
    "cloudbrute": Probe(("-h",), ok_codes=(0, 1, 2)),
    "s3scanner": Probe(("-version",)),
    "ffuf": Probe(("-V",)),
    "feroxbuster": Probe(("--version",)),
    # testssl.sh exits 0 on --version only when its own prerequisites
    # (openssl, hexdump, ps, ...) are present.
    "testssl.sh": Probe(("--version",)),
    "whatweb": Probe(("--version",)),
    "wpscan": Probe(("--version",)),
    "sqlmap": Probe(("--version",)),
    "wafw00f": Probe(("--version",)),
    "paramspider": Probe(("-h",)),
    "linkfinder": Probe(("-h",)),
    "corsy": Probe(("-h",)),
    "trufflehog": Probe(("--version",)),
    "maigret": Probe(("--version",)),
}


def _run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        argv, capture_output=True, text=True, timeout=90, check=False
    )


def check_binaries(names: list[str]) -> list[str]:
    """Execute each binary's probe; return human-readable failures."""
    failures: list[str] = []
    for name in names:
        if shutil.which(name) is None:
            failures.append(f"{name}: not found on PATH")
            continue
        probe = PROBES[name]
        try:
            result = _run([name, *probe.args])
        except (OSError, subprocess.TimeoutExpired) as exc:
            failures.append(f"{name}: {type(exc).__name__}: {exc}")
            continue
        if result.returncode not in probe.ok_codes:
            tail = (result.stderr or result.stdout).strip().splitlines()[-1:]
            failures.append(f"{name}: exit {result.returncode} {tail[0][:120] if tail else ''}")
        else:
            print(f"  ok  {name}")
    return failures


def check_fackel() -> list[str]:
    """Check the Python side: CLI, httpx resolution, bundled data and prompts."""
    failures: list[str] = []

    result = _run(["fackel", "--help"])
    if result.returncode != 0:
        failures.append(f"fackel --help: exit {result.returncode}")

    try:
        from fackel.prompts import compose_prompt
        from fackel.tools.scanning._wordlists import find_wordlist
        from fackel.tools.scanning.httpx_tool import _find_pd_httpx

        path = _find_pd_httpx()
        with open(path, "rb") as fh:
            if fh.read(4) != b"\x7fELF":
                failures.append(f"httpx resolves to a non-ELF file: {path}")
        if not find_wordlist(""):
            failures.append("no wordlist found (bundled fallback missing)")
        if not compose_prompt("triage"):
            failures.append("compose_prompt('triage') returned an empty prompt")
    except Exception as exc:
        failures.append(f"fackel python checks: {type(exc).__name__}: {exc}")

    if os.geteuid() == 0:
        failures.append("running as root; the image should use the 'fackel' user")
    return failures


def check_nuclei_templates() -> list[str]:
    """Templates must be baked in: scans may run without internet access."""
    result = _run(["nuclei", "-tl", "-silent", "-duc"])
    count = len([line for line in result.stdout.splitlines() if line.strip()])
    if result.returncode != 0 or count < 100:
        return [f"nuclei templates missing or incomplete ({count} listed)"]
    print(f"  ok  nuclei templates ({count})")
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mode", choices=("minimal", "full"), default="full")
    args = parser.parse_args()

    names = list(CORE) if args.mode == "minimal" else list(PROBES)
    print(f"Verifying {len(names)} binaries ({args.mode} image)")
    failures = check_binaries(names)
    failures += check_nuclei_templates()
    failures += check_fackel()

    if failures:
        print("\nFAILED:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("\nAll checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
