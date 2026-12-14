"""Static guards that keep the Docker image in sync with the project.

The image is only built in CI (it takes minutes), so these fast checks catch
the regressions that previously broke it: a tool added without being installed
in the image, unpinned downloads, a package that does not exist on the base
distribution, and a missing probe in the image verifier.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

from fackel.tooling.binaries import TOOL_BINARIES

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "Dockerfile").read_text()


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "verify_image", ROOT / "scripts" / "verify-image.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve annotations via sys.modules
    spec.loader.exec_module(module)
    return module


verifier = _load_verifier()

# Binaries that are installed under a different name/path in the Dockerfile.
_DOCKERFILE_TOKEN = {"testssl.sh": "testssl"}

# Every binary Fackel can invoke: tool wrappers plus httpx_scan and whois.
ALL_BINARIES = sorted(set(TOOL_BINARIES.values()) | {"httpx", "whois"})


@pytest.mark.parametrize("binary", ALL_BINARIES)
def test_every_required_binary_is_installed_by_the_dockerfile(binary: str) -> None:
    token = _DOCKERFILE_TOKEN.get(binary, binary).lower()
    assert token in DOCKERFILE.lower(), (
        f"{binary!r} is required by a tool but the Dockerfile never installs it"
    )


@pytest.mark.parametrize("binary", ALL_BINARIES)
def test_every_required_binary_has_an_image_probe(binary: str) -> None:
    assert binary in verifier.PROBES, (
        f"add {binary!r} to PROBES in scripts/verify-image.py so CI executes it"
    )


def test_probes_do_not_reference_unknown_binaries() -> None:
    assert set(verifier.PROBES) <= set(ALL_BINARIES)


def test_core_binaries_are_a_subset_of_the_probes() -> None:
    assert set(verifier.CORE) <= set(verifier.PROBES)


def test_no_floating_tool_versions() -> None:
    """``@latest`` / ``@master`` / ``main`` make builds irreproducible (and broke the image)."""
    offenders = [
        line.strip()
        for line in DOCKERFILE.splitlines()
        if not line.lstrip().startswith("#") and re.search(r"@latest|@master|@main|/main/", line)
    ]
    assert not offenders, f"unpinned references in Dockerfile: {offenders}"


def test_git_clones_are_pinned_to_a_commit() -> None:
    assert not re.search(r"git clone", DOCKERFILE), "use the pinned git_pin helper, not git clone"
    for arg in re.findall(r"^ARG (\w+_COMMIT)=(\S+)$", DOCKERFILE, flags=re.M):
        assert re.fullmatch(r"[0-9a-f]{40}", arg[1]), f"{arg[0]} must be a full 40-char SHA"


def test_python_dependencies_come_from_the_lockfile() -> None:
    assert "uv sync --frozen" in DOCKERFILE
    assert "pip install --no-cache-dir ." not in DOCKERFILE
    assert (ROOT / "uv.lock").exists()


def test_seclists_is_not_apt_installed() -> None:
    """``seclists`` is not packaged for Debian bookworm; ``apt-get install`` fails."""
    apt_block = re.search(r"apt-get install[^\n]*(?:\\\n[^\n]*)*", DOCKERFILE)
    assert apt_block and "seclists" not in apt_block.group(0)


def test_testssl_prerequisites_are_installed() -> None:
    for package in ("bsdextrautils", "procps", "openssl"):
        assert package in DOCKERFILE, f"testssl.sh needs {package}"


def test_go_binaries_do_not_share_a_directory_with_pip_scripts() -> None:
    """The Python ``httpx`` CLI would otherwise overwrite ProjectDiscovery's binary."""
    assert "/opt/tools/bin" in DOCKERFILE
    assert re.search(r"^ENV PATH=/opt/tools/bin:", DOCKERFILE, flags=re.M)


def test_image_runs_as_a_non_root_user() -> None:
    users = re.findall(r"^USER (\S+)$", DOCKERFILE, flags=re.M)
    assert users and users[-1] not in {"root", "0"}


def test_dockerignore_keeps_secrets_out_of_the_context() -> None:
    ignore = (ROOT / ".dockerignore").read_text().splitlines()
    assert ".env" in ignore and "!.env.example" in ignore
    assert "uv.lock" not in ignore


def test_wrappers_use_the_system_python_not_the_venv() -> None:
    """linkfinder/corsy dependencies live in the system python, not /opt/venv."""
    assert not re.search(r"exec python3 ", DOCKERFILE)


def test_non_python_package_data_is_declared() -> None:
    """A non-editable install (wheel, Docker) must ship prompts and wordlists."""
    import tomllib

    package_data = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["setuptools"][
        "package-data"
    ]
    assert "**/*.md" in package_data["fackel.prompts"]
    assert "wordlists/*.txt" in package_data["fackel.tools.scanning"]
