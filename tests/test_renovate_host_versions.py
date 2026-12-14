"""Offline contract for explicit Renovate-managed host versions."""

import json
import re
import subprocess

import yaml
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

# The other pins are intentionally operator-managed (checksums or runtime state).
EXPECTED = {
    "kubectl_version": ("github-tags", "kubernetes/kubernetes"),
    "talosctl_version": ("github-releases", "siderolabs/talos"),
    "flux_version": ("github-releases", "fluxcd/flux2"),
    "helm_version": ("github-releases", "helm/helm"),
    "omni_version": ("docker", "ghcr.io/siderolabs/omni"),
    "omni_dex_version": ("docker", "ghcr.io/dexidp/dex"),
    "hermes_release_version": ("github-releases", "NousResearch/hermes-agent"),
}


def test_only_supported_host_pins_are_extracted():
    config = json.loads((ROOT / "renovate.json").read_text())
    assert config["automerge"] is False
    assert config["platformAutomerge"] is False
    assert config["enabledManagers"] == [
        "github-actions", "terraform", "custom.regex"
    ]
    assert len(config["customManagers"]) == 1

    # Python spells named groups differently than Renovate's JS/RE2 syntax.
    expression = config["customManagers"][0]["matchStrings"][0]
    expression = expression.replace("(?<", "(?P<")
    group_vars = (ROOT / "ansible/group_vars/all/versions.yml").read_text()
    matches = list(re.finditer(expression, group_vars))
    actual = {}
    for match in matches:
        groups = match.groupdict()
        key = groups["variable"]
        assert key not in actual
        assert groups["currentValue"]
        actual[key] = (groups["datasource"], groups["depName"])

    assert actual == EXPECTED



def test_talosctl_cli_tracks_the_deployed_talos_minor_and_has_scoped_install_tag():
    versions = yaml.safe_load(
        (ROOT / "ansible/group_vars/all/versions.yml").read_text()
    )
    # The current talos-home nodes run v1.14.x; keep the installed CLI on that
    # compatible minor. A deliberate cluster version change must review this.
    assert re.fullmatch(r"v1\.14\.\d+", versions["talosctl_version"])
    tasks = (ROOT / "ansible/roles/toolchain/tasks/main.yml").read_text()
    task = tasks.split("- name: Install talosctl", 1)[1].split("- name:", 1)[0]
    assert "tags: [talosctl]" in task
    assert "{{ talosctl_version }}" in task
    assert "checksum: \"sha256:" in task


def test_hermes_uses_only_stable_release_tags():
    config = json.loads((ROOT / "renovate.json").read_text())
    rules = [
        rule for rule in config["packageRules"]
        if "NousResearch/hermes-agent" in rule.get("matchPackageNames", [])
    ]
    assert len(rules) == 1
    assert rules[0]["allowedVersions"] == "/^v(?:0|[1-9][0-9]{0,2})\\.[0-9]+\\.[0-9]+$/"
    assert rules[0]["matchFileNames"] == [
        "ansible/group_vars/all/versions.yml"
    ]
    values = yaml.safe_load(
        (ROOT / "ansible/group_vars/all/versions.yml").read_text()
    )
    stable = r"v(?:0|[1-9][0-9]{0,2})\.[0-9]+\.[0-9]+"
    assert re.fullmatch(stable, values["hermes_release_version"])
    assert re.fullmatch(stable, "v2026.9.24") is None
    assert "hermes_install_commit:" not in (
        ROOT / "ansible/group_vars/control.yml"
    ).read_text()


def test_python_updates_stay_within_offline_ci_compatibility():
    config = json.loads((ROOT / "renovate.json").read_text())
    rules = [
        rule for rule in config["packageRules"]
        if rule.get("matchPackageNames") == ["python"]
    ]
    assert len(rules) == 1
    assert rules[0]["allowedVersions"] == "<3.15"


def test_opentofu_registry_is_not_silently_switched():
    config = json.loads((ROOT / "renovate.json").read_text())
    assert any(
        rule.get("matchDatasources") == [
            "terraform-provider", "terraform-module"
        ]
        and rule.get("registryUrls") == ["https://registry.opentofu.org"]
        for rule in config["packageRules"]
    )


def test_cli_update_names_do_not_look_like_cluster_upgrades():
    config = json.loads((ROOT / "renovate.json").read_text())
    expected = {
        "kubernetes/kubernetes": "kubectl",
        "siderolabs/talos": "talosctl",
        "fluxcd/flux2": "flux-cli",
        "helm/helm": "helm-cli",
    }
    aliases = [
        rule for rule in config["packageRules"]
        if "overrideDepName" in rule
    ]
    assert len(aliases) == len(expected)
    actual = {}
    for rule in aliases:
        assert rule["matchFileNames"] == [
            "ansible/group_vars/all/versions.yml"
        ]
        assert len(rule["matchPackageNames"]) == 1
        package = rule["matchPackageNames"][0]
        assert package not in actual
        actual[package] = rule["overrideDepName"]
    assert actual == expected

    # Keep canonical upstream references for release lookups. Aliases only
    # affect Renovate dependency naming, never the watched or installed version.
    group_vars = (ROOT / "ansible/group_vars/all/versions.yml").read_text()
    assert "# renovate: datasource=github-tags depName=kubernetes/kubernetes" in group_vars
    assert "# renovate: datasource=github-releases depName=siderolabs/talos" in group_vars



def test_control_inventory_receives_reviewed_pins():
    expected = yaml.safe_load(
        (ROOT / "ansible/group_vars/all/versions.yml").read_text()
    )
    # Check actual host_group_vars loading without contacting control-01.
    result = subprocess.run(
        [
            "ansible-inventory", "-i", "inventory.ini.example",
            "--playbook-dir", ".", "--host", "control-01",
        ],
        cwd=ROOT / "ansible",
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    host = json.loads(result.stdout)
    assert len(expected) == len(EXPECTED)
    for variable, value in expected.items():
        assert host[variable] == value
