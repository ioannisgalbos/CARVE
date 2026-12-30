"""Tests guarding the Cisco ASA Configuration Reference docs.

Ensures:
1. Every registered cisco_asa section (all 55) has a reference entry.
2. Generated field tables, DAG dependencies, and CLI blocks are up to date.
3. Every YAML code block in docs/asa-reference/*.md passes CARVE schema and plugin validation.
4. Every internal markdown link and #anchor in docs/asa-reference/*.md resolves cleanly.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from carve.core.engine import Engine  # noqa: E402
from carve.core.plugin import PluginRegistry, ValidationContext  # noqa: E402
from carve.platforms.cisco_asa import register as register_asa  # noqa: E402
from scripts.gen_config_reference import OUT_DIR, generate_all  # noqa: E402

DOCS_DIR = REPO_ROOT / "docs"
YAML_BLOCK_RE = re.compile(r"^\x60\x60\x60yaml\n(.*?)^\x60\x60\x60", re.MULTILINE | re.DOTALL)
SECTION_HEADING_RE = re.compile(r"^## \x60([a-z0-9-]+)\x60 \{#([a-z0-9-]+)\}$", re.MULTILINE)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
EXPLICIT_ANCHOR_RE = re.compile(r"\{#([a-z0-9-]+)\}")
HEADING_RE = re.compile(r"^#{1,6}\s+(.+)$", re.MULTILINE)


def _slugify_heading(text: str) -> str:
    cleaned = EXPLICIT_ANCHOR_RE.sub("", text).strip().lower()
    cleaned = re.sub(r"[\x60*_~\"'(),.:/]", "", cleaned)
    cleaned = re.sub(r"[^a-z0-9\s-]", "", cleaned)
    cleaned = re.sub(r"\s+", "-", cleaned)
    return cleaned.strip("-")


def _anchors_in_file(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8")
    anchors: set[str] = set(EXPLICIT_ANCHOR_RE.findall(text))
    for m in HEADING_RE.finditer(text):
        anchors.add(_slugify_heading(m.group(1)))
    return anchors


def test_all_registered_asa_sections_have_reference_entry() -> None:
    reg = PluginRegistry()
    register_asa(reg)
    registered = {p.name for p in reg.list("cisco_asa")}

    found: dict[str, Path] = {}
    for md_file in sorted(OUT_DIR.glob("*.md")):
        if md_file.name in {"index.md", "recipes.md"}:
            continue
        for sec, anchor in SECTION_HEADING_RE.findall(md_file.read_text(encoding="utf-8")):
            assert sec == anchor, f"Mismatched anchor for {sec} in {md_file}"
            assert sec not in found, f"Duplicate section '{sec}' in {found[sec]} and {md_file}"
            found[sec] = md_file

    missing = registered - set(found)
    extra = set(found) - registered
    assert not missing, f"ASA sections missing from docs/asa-reference/: {sorted(missing)}"
    assert not extra, f"Unknown ASA sections in docs/asa-reference/: {sorted(extra)}"


def test_asa_reference_pages_are_up_to_date() -> None:
    expected = generate_all()
    actual_files = set(OUT_DIR.glob("*.md"))
    assert actual_files == set(expected), (
        f"File mismatch in docs/asa-reference/: "
        f"missing={sorted(set(expected) - actual_files)}, "
        f"extra={sorted(actual_files - set(expected))}"
    )
    for path, expected_content in sorted(expected.items()):
        actual_content = path.read_text(encoding="utf-8")
        assert actual_content == expected_content, (
            f"{path.relative_to(REPO_ROOT)} is stale; run 'python scripts/gen_config_reference.py'"
        )


def test_all_yaml_examples_in_asa_reference_pass_carve_validation() -> None:
    reg = PluginRegistry()
    register_asa(reg)

    block_count = 0
    for md_file in sorted(OUT_DIR.glob("*.md")):
        text = md_file.read_text(encoding="utf-8")
        for idx, block in enumerate(YAML_BLOCK_RE.findall(text), start=1):
            parsed = yaml.safe_load(block)
            assert isinstance(parsed, dict), f"{md_file.name} YAML block #{idx} must be a mapping"
            block_count += 1
            for sec_name, desired in parsed.items():
                plugin = reg.get("cisco_asa", sec_name)
                jsonschema.validate(instance=desired, schema=plugin.schema())
                issues = plugin.validate(desired, ValidationContext(sections=parsed))
                errors = [i for i in issues if getattr(i, "severity", "error") == "error"]
                assert not errors, (
                    f"{md_file.name} YAML block #{idx} section '{sec_name}' "
                    f"failed validation: {errors}"
                )

    # 55 sections * 2 examples (minimal + typical) + 6 multi-section recipes = 116 YAML blocks
    assert block_count >= 116, f"Expected at least 116 validated YAML blocks, found {block_count}"


def test_quickstart_yaml_blocks_pass_carve_validation(
    tmp_path: Path, monkeypatch
) -> None:
    text = (DOCS_DIR / "get-started" / "quickstart.md").read_text(encoding="utf-8")
    blocks = YAML_BLOCK_RE.findall(text)
    assert len(blocks) >= 2, "Expected Quickstart to contain repository and device YAML blocks"
    fence = chr(96) * 3
    assert len(blocks) == len(re.findall(rf"^\s*{fence}ya?ml\b", text, re.MULTILINE))

    devices = tmp_path / "config" / "devices"
    devices.mkdir(parents=True)
    device_count = 0
    settings_count = 0
    for idx, block in enumerate(blocks, start=1):
        parsed = yaml.safe_load(block)
        assert isinstance(parsed, dict), f"Quickstart YAML block #{idx} must be a mapping"
        if "metadata" in parsed:
            hostname = parsed["metadata"]["hostname"]
            (devices / f"{hostname}.yaml").write_text(block, encoding="utf-8")
            device_count += 1
        elif "platform" in parsed:
            settings_count += 1
            assert settings_count == 1, "Multiple Quickstart carve.yaml blocks"
            assert set(parsed) <= {"platform", "spec_dirs", "secrets", "snapshot"}, parsed
            (tmp_path / "carve.yaml").write_text(block, encoding="utf-8")
        else:
            raise AssertionError(f"Unrecognized Quickstart YAML block #{idx}: {list(parsed)}")

    assert device_count and settings_count == 1
    for key in set(re.findall(r"\{\{\s*secret:(\w+)\s*\}\}", text)):
        monkeypatch.setenv(f"CARVE_SECRET_{key}", "documentation-test-value")

    report = Engine(tmp_path).validate()
    assert report.valid, [issue.model_dump() for issue in report.issues]
    assert not report.issues, [issue.model_dump() for issue in report.issues]
    assert len(report.hosts) == device_count


def test_asa_reference_internal_links_and_anchors() -> None:
    files_to_check = [*sorted(OUT_DIR.glob("*.md")), DOCS_DIR / "about" / "coverage-roadmap.md"]
    anchor_cache: dict[Path, set[str]] = {}

    for md_file in files_to_check:
        text = md_file.read_text(encoding="utf-8")
        for raw_target in MD_LINK_RE.findall(text):
            if raw_target.startswith(("http://", "https://", "mailto:")):
                continue
            if raw_target.startswith("#"):
                target_path = md_file
                anchor = raw_target[1:]
            else:
                if "#" in raw_target:
                    rel, anchor = raw_target.split("#", 1)
                else:
                    rel, anchor = raw_target, ""
                target_path = (md_file.parent / rel).resolve()
                assert target_path.exists(), (
                    f"Broken link '{raw_target}' in {md_file.relative_to(REPO_ROOT)}"
                )
            if anchor and target_path.suffix == ".md":
                if target_path not in anchor_cache:
                    anchor_cache[target_path] = _anchors_in_file(target_path)
                assert anchor in anchor_cache[target_path], (
                    f"Broken anchor '#{anchor}' -> {target_path.relative_to(REPO_ROOT)} "
                    f"(from {md_file.relative_to(REPO_ROOT)})"
                )
