"""Supply-chain tests: hash-pinned locks, hash-enforcing install path, environment integrity, recorded audit results."""

from __future__ import annotations

import base64
import glob
import hashlib
import importlib.metadata as metadata
import importlib.util
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from conftest import PROJECT_ROOT

SC = PROJECT_ROOT / "scripts" / "supply_chain"
HASHED = PROJECT_ROOT / "requirements-hashed.txt"
BUILD_HASHED = PROJECT_ROOT / "requirements-build-hashed.txt"
AUDIT_HASHED = SC / "requirements-audit-hashed.txt"
LOCKS = [
    (PROJECT_ROOT / "requirements-lock.txt", HASHED),
    (PROJECT_ROOT / "requirements-build.txt", BUILD_HASHED),
    (SC / "requirements-audit.txt", AUDIT_HASHED),
]
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9._+!-]+)\s*$")
FORBIDDEN_OPTIONS = re.compile(r"(--index-url|--extra-index-url|--find-links|-f\s|git\+|https?://|file:|^-e\s|--trusted-host)", re.M)


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SC / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pins(path: Path) -> dict[str, str]:
    pins = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            match = PIN.match(line)
            assert match, f"{path.name}: not an exact pin: {raw!r}"
            pins[_norm(match.group(1))] = match.group(2)
    return pins


def _hashed_blocks(path: Path) -> dict[str, tuple[str, list[str]]]:
    blocks: dict[str, tuple[str, list[str]]] = {}
    current = None
    for raw in path.read_text(encoding="ascii").splitlines():
        line = raw.strip()
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\]+)", line)
        if match and not line.startswith("#"):
            current = _norm(match.group(1))
            blocks[current] = (match.group(2), [])
        elif line.startswith("--hash=") and current:
            blocks[current][1].append(line.split("=", 1)[1].rstrip(" \\"))
    return blocks


@pytest.mark.parametrize("pin_file,hashed_file", LOCKS, ids=lambda p: p.name if hasattr(p, "name") else str(p))
def test_hashed_lock_covers_exactly_the_exact_pins(pin_file, hashed_file):
    assert _pins(pin_file) == {name: version for name, (version, _) in _hashed_blocks(hashed_file).items()}


@pytest.mark.parametrize("hashed_file", [HASHED, BUILD_HASHED, AUDIT_HASHED], ids=lambda p: p.name)
def test_every_package_has_valid_sha256_hashes_and_no_alternate_sources(hashed_file):
    text = hashed_file.read_text(encoding="ascii")
    assert not FORBIDDEN_OPTIONS.search(text.replace("# ", "#")), "lock must not select another index/URL/VCS source"
    blocks = _hashed_blocks(hashed_file)
    assert blocks
    for name, (_, hashes) in blocks.items():
        assert hashes, f"{name}: no hashes"
        for h in hashes:
            assert re.fullmatch(r"sha256:[0-9a-f]{64}", h), f"{name}: malformed hash {h!r}"
        assert len(set(hashes)) == len(hashes), f"{name}: duplicate hashes"


@pytest.mark.parametrize("pin_file,hashed_file", LOCKS, ids=lambda p: p.name if hasattr(p, "name") else str(p))
def test_hashed_lock_is_not_stale_relative_to_its_source(pin_file, hashed_file):
    header = hashed_file.read_text(encoding="ascii").splitlines()[:6]
    recorded = re.search(r"source: .*\(sha256 ([0-9a-f]{64})\)", "\n".join(header))
    assert recorded, "hashed lock header lacks the source hash"
    assert recorded.group(1) == hashlib.sha256(pin_file.read_bytes()).hexdigest(), (
        f"{pin_file.name} changed after {hashed_file.name} was generated - regenerate with make_hashed_lock.py"
    )


def test_direct_dependency_pins_in_pyproject_agree_with_the_locks():
    project = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    runtime = _pins(PROJECT_ROOT / "requirements-lock.txt")
    for spec in project["project"]["dependencies"] + project["project"]["optional-dependencies"]["dev"]:
        name, _, version = spec.partition("==")
        assert runtime[_norm(name)] == version, spec
    build = _pins(PROJECT_ROOT / "requirements-build.txt")
    assert project["build-system"]["requires"] == [f"setuptools=={build['setuptools']}"]


def test_install_path_enforces_hashes_wheels_only_and_pinned_build_backend():
    setup = (PROJECT_ROOT / "scripts" / "setup.ps1").read_text(encoding="utf-8")
    for required in ("--require-hashes", "--only-binary=:all:", "--no-deps", "--no-build-isolation", "requirements-hashed.txt", "requirements-build-hashed.txt"):
        assert required in setup, required
    assert not re.search(r"pip'?,?\s*'install'.*-r\W+\$lockFile", setup), "unhashed install path must not return"
    assert "requirements-lock.txt" not in setup


def test_installed_environment_matches_the_hashed_lock():
    result = subprocess.run([sys.executable, "-I", str(SC / "verify_environment.py"), "--skip-records"], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "packages in lock: 35" in result.stdout


def test_installed_files_still_match_their_record_hashes_deep():
    """Re-hashes every installed file of every locked package (detects post-install tampering). ~30 s."""
    result = subprocess.run([sys.executable, "-I", str(SC / "verify_environment.py")], capture_output=True, text=True, timeout=600)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "installed files verified against RECORD sha256" in result.stdout


def _fake_distribution(tmp_path: Path):
    site = tmp_path / "site"
    pkg = site / "fakepkg"
    pkg.mkdir(parents=True)
    content = b"VALUE = 1\n"
    (pkg / "__init__.py").write_bytes(content)
    dist_info = site / "fakepkg-1.0.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text("Metadata-Version: 2.1\nName: fakepkg\nVersion: 1.0\n", encoding="utf-8")
    digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode()
    (dist_info / "RECORD").write_text(
        f"fakepkg/__init__.py,sha256={digest},{len(content)}\nfakepkg-1.0.dist-info/METADATA,,\nfakepkg-1.0.dist-info/RECORD,,\n", encoding="utf-8"
    )
    return pkg / "__init__.py", metadata.PathDistribution(dist_info)


def test_environment_verifier_detects_tampering_and_deletion_positive_control(tmp_path):
    """The verifier must FAIL when an installed file is modified or removed (and pass when untouched)."""
    verify = _load("verify_environment")
    target, dist = _fake_distribution(tmp_path)
    assert verify.verify_record(dist) == (1, [])
    target.write_bytes(b"VALUE = 2  # tampered\n")
    checked, problems = verify.verify_record(dist)
    assert checked == 1 and problems and "HASH MISMATCH" in problems[0]
    target.unlink()
    _, problems = verify.verify_record(dist)
    assert problems and problems[0].startswith("missing")


def test_lock_generator_rejects_anything_that_is_not_an_exact_pin(tmp_path):
    gen = _load("make_hashed_lock")
    good = tmp_path / "good.txt"
    good.write_text("# comment\nfoo==1.2.3\nBar_baz==0.1\n", encoding="utf-8")
    assert gen.read_pins(good) == [("foo", "1.2.3"), ("Bar_baz", "0.1")]
    for bad_line in ("foo", "foo>=1.0", "foo~=1.0", "foo==1.*", "git+https://example.invalid/x.git", "foo==1.0 --hash=sha256:abc"):
        bad = tmp_path / "bad.txt"
        bad.write_text(bad_line + "\n", encoding="utf-8")
        with pytest.raises(SystemExit):
            gen.read_pins(bad)


def _latest(pattern: str) -> dict:
    files = sorted(glob.glob(str(PROJECT_ROOT / "docs" / "audit" / pattern)))
    assert files, f"no recorded audit matching {pattern}"
    return json.loads(Path(files[-1]).read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "pattern,minimum",
    [
        ("pip-audit-runtime-lock-pypi-2*.json", 35),
        ("pip-audit-runtime-lock-osv-2*.json", 35),
        ("pip-audit-build-lock-pypi-2*.json", 1),
        ("pip-audit-audit-tool-lock-pypi-2*.json", 27),
        ("pip-audit-installed-runtime-env-osv-2*.json", 38),
        ("pip-audit-installed-runtime-env-pypi-2*.json", 37),
    ],
)
def test_recorded_audit_results_are_complete_and_clean(pattern, minimum):
    """Documents the recorded 2026-11-30 audit evidence (data at rest; re-run scripts/supply_chain/audit.ps1 to refresh)."""
    deps = _latest(pattern)["dependencies"]
    audited = [d for d in deps if "vulns" in d]
    assert len(audited) >= minimum
    assert all(d["vulns"] == [] for d in audited), [d["name"] for d in audited if d["vulns"]]
    skipped = [d["name"] for d in deps if "skip_reason" in d]
    assert set(skipped) <= {"claude-cad-bridge"}, skipped
