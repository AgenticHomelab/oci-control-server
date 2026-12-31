"""Offline contracts for staging the former private Hermes Ansible entrypoints."""

import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ANSIBLE = ROOT / "ansible"
ROLE = ANSIBLE / "roles/hermes"

PLAYBOOKS = {
    "hermes-fleet-health.yml": {"fleet-health"},
    "hermes-omni-key-renewal.yml": {"omni-key-renewal"},
    "hermes-operational-access.yml": {"operational-access"},
    "hermes-truenas-opentofu.yml": {"truenas-opentofu", "truenas-opentofu-selector"},
    "hermes-flux-mcp.yml": {"flux-mcp"},
    "hermes-grafana-mcp.yml": {"grafana-mcp"},
    "talos-renovate-dispatch.yml": {"renovate-nightly-dispatch"},
}


def _listed_task_names(output):
    return [
        line.split(" : ", 1)[1].split("TAGS:", 1)[0].strip()
        for line in output.splitlines()
        if "TAGS:" in line and " : " in line
    ]


def test_truenas_readonly_monitor_selects_only_approved_tasks():
    command = [
        "ansible-playbook",
        "-i", "inventory.ini.example",
        "-c", "local",
        "--limit", "control-01",
    ]
    result = subprocess.run(
        [
            *command,
            "--tags", "truenas-readonly-monitor",
            "hermes-fleet-health.yml",
            "--list-tasks",
        ],
        cwd=ANSIBLE,
        check=True,
        capture_output=True,
        text=True,
    )
    task_names = _listed_task_names(result.stdout)
    role_tasks = yaml.safe_load((ROLE / "tasks/fleet-health.yml").read_text())
    selected_role_tasks = [
        task for task in role_tasks
        if "truenas-readonly-monitor" in task.get("tags", [])
    ]
    assert selected_role_tasks
    guard_tasks = {
        "Require explicit private Hermes operations source",
        "Require the intended host and operator review before apply",
    }
    for task in selected_role_tasks:
        if task["name"] in guard_tasks:
            expected_tags = ["truenas-readonly-monitor", "flux-mcp-nightly-prompt", "fleet-collectors"]
        elif task["name"] == "Create fleet prompt directory":
            expected_tags = ["truenas-readonly-monitor", "flux-mcp-nightly-prompt"]
        else:
            expected_tags = ["truenas-readonly-monitor"]
        assert task["tags"] == expected_tags

    assert task_names == [
        "Require explicit private Hermes operations source",
        "Require the intended host and operator review before apply",
        "Create native fleet skill directory",
        "Install native fleet policy skill",
        "Create fleet prompt directory",
        "Install only the TrueNAS daily health prompt",
    ]
    assert "Install reviewed operational policy without changing access" not in task_names
    assert "Install source-controlled native job prompts" not in task_names
    assert task_names.count("Install only the TrueNAS daily health prompt") == 1

    host_result = subprocess.run(
        [
            *command,
            "--tags", "truenas-readonly-monitor",
            "hermes-fleet-health.yml",
            "--list-hosts",
        ],
        cwd=ANSIBLE,
        check=True,
        capture_output=True,
        text=True,
    )
    listed_hosts = [
        line.strip()
        for line in host_result.stdout.splitlines()
        if line.startswith("      ") and line.strip()
    ]
    assert listed_hosts == ["control-01"]

    default_result = subprocess.run(
        [*command, "hermes-fleet-health.yml", "--list-tasks"],
        cwd=ANSIBLE,
        check=True,
        capture_output=True,
        text=True,
    )
    default_task_names = _listed_task_names(default_result.stdout)
    assert default_task_names == [
        "Require explicit private Hermes operations source",
        "Require the intended host and operator review before apply",
        "Create native fleet skill directory",
        "Install native fleet policy skill",
        "Install reviewed operational policy without changing access",
        "Create fleet prompt directory",
        "Install source-controlled native job prompts",
        "Create Talos native-health reference directory",
        "Install the Talos native-health reference",
        "Install only the TrueNAS daily health prompt",
    ]
    assert default_task_names.count("Install only the TrueNAS daily health prompt") == 1
    assert default_task_names.count("Install the Talos native-health reference") == 1


def test_flux_mcp_nightly_prompt_selector_is_documented():
    contract = " ".join((ROOT / "docs/hermes-operations-source.md").read_text().split())
    for clause in (
        "### Narrow Flux MCP nightly health prompt selector",
        "--tags flux-mcp-nightly-prompt",
        "copies only the existing `talos-nightly-health.md` prompt",
        "excludes shared skills and all other prompts",
        "does not change any native job record or schedule",
    ):
        assert clause in contract


def test_flux_mcp_nightly_prompt_selector_is_prompt_only():
    command = [
        "ansible-playbook",
        "-i", "inventory.ini.example",
        "-c", "local",
        "--limit", "control-01",
    ]
    result = subprocess.run(
        [
            *command,
            "--tags", "flux-mcp-nightly-prompt",
            "hermes-fleet-health.yml",
            "--list-tasks",
        ],
        cwd=ANSIBLE,
        check=True,
        capture_output=True,
        text=True,
    )
    task_names = _listed_task_names(result.stdout)
    assert task_names == [
        "Require explicit private Hermes operations source",
        "Require the intended host and operator review before apply",
        "Create fleet prompt directory",
        "Install only the Talos nightly health prompt for Flux MCP",
    ]

    role_tasks = yaml.safe_load((ROLE / "tasks/fleet-health.yml").read_text())
    selected = [task for task in role_tasks if "flux-mcp-nightly-prompt" in task.get("tags", [])]
    assert [task["name"] for task in selected] == task_names
    by_name = {task["name"]: task for task in selected}
    prompt_task = by_name["Install only the Talos nightly health prompt for Flux MCP"]
    assert prompt_task["ansible.builtin.copy"] == {
        "src": "{{ hermes_private_operations_dir }}/fleet-health/talos-nightly-health.md",
        "dest": "/home/hermes/.hermes/fleet-health/talos-nightly-health.md",
        "mode": "0640",
    }
    assert prompt_task.get("tags") == ["never", "flux-mcp-nightly-prompt"]
    assert "Install native fleet policy skill" not in task_names
    assert "Install only the TrueNAS daily health prompt" not in task_names
    assert "Install source-controlled native job prompts" not in task_names

    host_result = subprocess.run(
        [
            *command,
            "--tags", "flux-mcp-nightly-prompt",
            "hermes-fleet-health.yml",
            "--list-hosts",
        ],
        cwd=ANSIBLE,
        check=True,
        capture_output=True,
        text=True,
    )
    listed_hosts = [
        line.strip()
        for line in host_result.stdout.splitlines()
        if line.startswith("      ") and line.strip()
    ]
    assert listed_hosts == ["control-01"]


def test_fleet_collectors_selector_installs_only_readonly_scripts():
    command = [
        "ansible-playbook",
        "-i", "inventory.ini.example",
        "-c", "local",
        "--limit", "control-01",
    ]
    result = subprocess.run(
        [
            *command,
            "--tags", "fleet-collectors",
            "hermes-fleet-health.yml",
            "--list-tasks",
        ],
        cwd=ANSIBLE,
        check=True,
        capture_output=True,
        text=True,
    )
    task_names = _listed_task_names(result.stdout)
    assert task_names == [
        "Require explicit private Hermes operations source",
        "Require the intended host and operator review before apply",
        "Create native Hermes cron scripts directory",
        "Install shared read-only fleet collector library",
        "Install read-only native fleet pre-run collectors",
    ]
    assert "Install native fleet policy skill" not in task_names
    assert "Install source-controlled native job prompts" not in task_names


def test_truenas_selector_tasks_use_only_the_scoped_tag():
    tasks = yaml.safe_load((ROLE / "tasks/fleet-health.yml").read_text())
    selected = [
        task for task in tasks
        if "truenas-readonly-monitor" in task.get("tags", [])
    ]

    assert selected
    guard_tasks = {
        "Require explicit private Hermes operations source",
        "Require the intended host and operator review before apply",
    }
    for task in selected:
        if task["name"] in guard_tasks:
            expected_tags = ["truenas-readonly-monitor", "flux-mcp-nightly-prompt", "fleet-collectors"]
        elif task["name"] == "Create fleet prompt directory":
            expected_tags = ["truenas-readonly-monitor", "flux-mcp-nightly-prompt"]
        else:
            expected_tags = ["truenas-readonly-monitor"]
        assert task["tags"] == expected_tags
    assert [task["name"] for task in selected] == [
        "Require explicit private Hermes operations source",
        "Require the intended host and operator review before apply",
        "Create native fleet skill directory",
        "Install native fleet policy skill",
        "Create fleet prompt directory",
        "Install only the TrueNAS daily health prompt",
    ]

    by_name = {task["name"]: task for task in tasks}
    assert by_name["Create Talos native-health reference directory"]["ansible.builtin.file"]["path"] == (
        "/home/hermes/.hermes/skills/devops/fleet-health/references"
    )
    assert by_name["Install the Talos native-health reference"]["ansible.builtin.copy"] == {
        "src": "{{ hermes_private_operations_dir }}/fleet-health/references/talos-native-health.md",
        "dest": "/home/hermes/.hermes/skills/devops/fleet-health/references/talos-native-health.md",
        "mode": "0640",
    }
    assert by_name["Install reviewed operational policy without changing access"].get("tags", []) == []
    assert by_name["Install source-controlled native job prompts"].get("tags", []) == []
    assert by_name["Create Talos native-health reference directory"].get("tags", []) == []
    assert by_name["Install the Talos native-health reference"].get("tags", []) == []
    prompt_loop = by_name["Install source-controlled native job prompts"]["loop"]
    assert prompt_loop == [
        "talos-nightly-health",
        "talos-nightly-report",
        "opnsense-daily-security",
        "bazzite-daily-health",
        "infrastructure-weekly-report",
    ]
    assert "truenas-daily-health" not in prompt_loop


def test_tagged_prompt_skill_scope_preflights_existing_talos_reference():
    source_contract = " ".join((ROOT / "docs/hermes-operations-source.md").read_text().split())
    assert "Talos reference tasks remain outside this tag;" in source_contract
    assert "Before applying this scoped tag, verify the installed Talos reference is byte-identical to the source." in source_contract
    assert "Do not widen this rollout to repair reference drift." in source_contract


def test_all_legacy_operations_have_isolated_entrypoints():
    for name, expected in PLAYBOOKS.items():
        plays = yaml.safe_load((ANSIBLE / name).read_text())
        assert len(plays) == 1, name
        tasks = plays[0]["tasks"]
        actual = {
            task["ansible.builtin.import_role"]["tasks_from"]
            for task in tasks
            if "ansible.builtin.import_role" in task
            and "tasks_from" in task["ansible.builtin.import_role"]
        }
        assert actual == expected, name


def test_no_operational_entrypoint_added_to_normal_host_reconciliation():
    normal = (ANSIBLE / "playbook.yml").read_text()
    main = (ROLE / "tasks/main.yml").read_text()
    for name, task_names in PLAYBOOKS.items():
        assert name not in normal
        for task in task_names:
            assert f"import_tasks: {task}.yml" not in main


def test_private_assets_remain_outside_public_repository():
    protected = (
        "fleet-health.yml",
        "operational-access.yml",
        "omni-key-renewal.yml",
    )
    for name in protected:
        tasks = (ROLE / "tasks" / name).read_text()
        assert "hermes_private_operations_dir is defined" in tasks
        assert "hermes_private_operations_dir is match('^/')" in tasks
        assert "{{ hermes_private_operations_dir }}/" in tasks

    for path in (
        "files/fleet-health/SKILL.md",
        "files/homelab-operations/SKILL.md",
        "files/unslop/SKILL.md",
        "files/hermes-omni-key-renew",
        "vars/fleet-health.yml",
    ):
        assert not (ROLE / path).exists(), path


def test_omni_renewal_env_path_is_supplied_from_private_inputs():
    task = (ROLE / "tasks/omni-key-renewal.yml").read_text()
    service = (ROLE / "templates/hermes-omni-key-renewal.service.j2").read_text()
    assert "hermes_omni_credential_file is defined" in task
    assert "{{ hermes_omni_credential_file }}" in task
    assert "{{ hermes_omni_credential_file }}" in service
    assert "omni.env" not in service


def test_sudoers_policy_is_private_and_validated_before_installation():
    tasks = (ROLE / "tasks/operational-access.yml").read_text()
    assert "sudoers/hermes-admin" in tasks
    assert "visudo -cf" in tasks
    assert "NOPASSWD" not in tasks


def test_native_dispatch_and_key_renewal_remain_opt_in():
    dispatch = (ROLE / "tasks/renovate-nightly-dispatch.yml").read_text()
    renewal = (ROLE / "tasks/omni-key-renewal.yml").read_text()
    assert "talos_renovate_dispatch_reviewed" in dispatch
    assert "talos_renovate_dispatch_enabled" in dispatch
    assert "hermes_omni_key_renewal_reviewed" in renewal
    assert "hermes_omni_key_renewal_enable" in renewal
    assert "AgenticHomelab/talos-cluster" in (
        ROLE / "files/talos-renovate-dispatch.service"
    ).read_text()

def test_hermes_release_update_is_isolated_and_not_automatic():
    upgrade = yaml.safe_load((ANSIBLE / "hermes-update.yml").read_text())
    assert len(upgrade) == 1
    assert upgrade[0]["hosts"] == "control"
    tasks = upgrade[0]["tasks"]
    assert len(tasks) == 1
    assert tasks[0]["ansible.builtin.import_role"] == {
        "name": "hermes",
        "tasks_from": "release-update",
    }
    normal = (ROLE / "tasks/main.yml").read_text()
    main = (ANSIBLE / "playbook.yml").read_text()
    assert "release-update" not in normal
    assert "release-update" not in main
    assert "release-verify.yml" in normal
    assert "hermes_install_commit" not in normal

    update_tasks = yaml.safe_load(
        (ROLE / "tasks/release-update.yml").read_text()
    )
    commands = [
        task["ansible.builtin.command"]["argv"]
        for task in update_tasks
        if "ansible.builtin.command" in task
    ]
    assert any("update" in argv and "--plan" in argv for argv in commands)
    assert any(
        "refs/tags/{{ hermes_release_version }}^{}" in argv
        and "refs/tags/{{ hermes_release_version }}" in argv
        for argv in commands
    ), "Request the tag and its optional peeled commit"
    assert "hermes_upstream_tag_refs.stdout_lines[-1].split()[0]" in (
        ROLE / "tasks/release-update.yml"
    ).read_text()
    assert "resolve_source_target('stable', repository='NousResearch/hermes-agent')" in (
        ROLE / "tasks/release-update.yml"
    ).read_text()
    native_gate = next(
        task for task in update_tasks
        if task["name"].startswith("Refuse a native stable-channel target")
    )
    assert "hermes_native_channel_sha.stdout | trim == hermes_expected_sha" in str(native_gate)

    # The first native update on control-01 stopped at the older stable
    # channel's v0.22.0 target. Only that exact known intermediate SHA and
    # reviewed Matrix adapter blob may pass a second preflight.
    preflight = next(
        task for task in update_tasks
        if task["name"].startswith("Refuse altered or unreviewed legacy Matrix")
    )
    conditions = str(preflight["ansible.builtin.assert"]["that"])
    # Review of exact SHAs belongs to the Ansible preflight; avoid duplicate
    # digest literals (and false-positive secret detections) in the test.
    assert conditions.count("hermes_before_sha.stdout | trim") >= 3
    assert conditions.count("hermes_legacy_patch_blobs.results[0].stdout") >= 3
    assert conditions.count("hermes_checkout_status.stdout_lines | length) == 3") >= 2
    preflight_index = update_tasks.index(preflight)
    revision_index = next(
        i for i, task in enumerate(update_tasks)
        if task["name"] == "Read current Hermes checkout revision"
    )
    assert revision_index < preflight_index
    native_probe = next(
        task for task in update_tasks
        if task["name"].startswith("Resolve the target the installed Hermes updater")
    )
    assert native_probe["ansible.builtin.command"]["argv"][:3] == ["python3", "-B", "-c"]
    assert any(
        "update" in argv and "--channel" in argv
        and "stable" in argv and "--backup" in argv
        for argv in commands
    )
    approval = next(
        task for task in update_tasks
        if task["name"].startswith("Require explicit approval")
    )
    assert "hermes_update_reviewed" in str(approval)
    mutation = next(
        task for task in update_tasks
        if task["name"].startswith("Run Hermes upstream stable updater")
    )
    assert "not ansible_check_mode" in mutation["when"]
    assert mutation["become_user"] == "hermes"
    assert mutation["async"] > 0

    verify = (ROLE / "tasks/release-verify.yml").read_text()
    assert "refs/tags/{{ hermes_release_version }}^{commit}" in verify
    assert "hermes_installed_revision.stdout" in verify

def test_hermes_runtime_comes_from_upstream_pm_lock():
    normal = (ROLE / "tasks/main.yml").read_text()
    upgrade = (ROLE / "tasks/release-update.yml").read_text()
    units = (ROLE / "tasks/runtime-units.yml").read_text()
    gateway = (ROLE / "templates/hermes-gateway.service.j2").read_text()
    vars_file = (ANSIBLE / "group_vars/control.yml").read_text()

    assert "import_tasks: runtime-units.yml" in normal
    assert "import_tasks: runtime-units.yml" in upgrade
    assert "/pm/lock.json" in units
    assert "hermes_pm_runtime.packages.node.version" in units
    assert "hermes_pm_runtime.packages.npm.version" in units
    assert "hermes_pm_runtime.packages.node.version" in gateway
    assert "hermes_pm_runtime.packages.npm.version" in gateway
    assert "hermes_node_version:" not in vars_file
    assert "hermes_npm_version:" not in vars_file


def test_matrix_e2ee_source_overlay_is_reviewed_and_kept_out_of_normal_updates():
    import ast
    import hashlib

    files = ROLE / "files/matrix"
    module = files / "direct_key_delivery.py"
    regressions = files / "test_matrix_direct_key_delivery.py"
    cron_guard = files / "cron_delivery_guard.py"
    cron_guard_tests = files / "test_matrix_cron_delivery_guard.py"

    def blob_sha(path):
        source = path.read_bytes()
        return hashlib.sha1(
            b"blob " + str(len(source)).encode() + b"\x00" + source,
            usedforsecurity=False,
        ).hexdigest()

    import re
    # Keep reviewed hashes in the Ansible audit only, not a second test-owned list.
    audit_text = (ROLE / "tasks/matrix-overlay-verify.yml").read_text()
    reviewed = re.findall(r"'([0-9a-f]{40})'", audit_text)
    assert len(reviewed) == 5  # adapter, direct_key, direct_key_tests, cron_guard, cron_guard_tests
    assert [
        blob_sha(module),
        blob_sha(regressions),
        blob_sha(cron_guard),
        blob_sha(cron_guard_tests),
    ] == reviewed[1:]
    ast.parse(module.read_text())
    ast.parse(regressions.read_text())
    ast.parse(cron_guard.read_text())
    ast.parse(cron_guard_tests.read_text())
    assert "test_late_device_receives_current_index_without_history" in regressions.read_text()
    assert "test_rejects_oversized_cron_dump" in cron_guard_tests.read_text()

    patch = (files / "adapter-v1.0.7.patch").read_text()
    assert "from plugins.platforms.matrix.adapter_crypto import _CryptoStateStore" in patch
    assert "+                olm = DirectKeyDeliveryMachine" in patch
    assert "-            olm = OlmMachine" in patch
    assert "guard_outbound_matrix_message" in patch

    normal = (ROLE / "tasks/main.yml").read_text()
    upgrade = (ROLE / "tasks/release-update.yml").read_text()
    overlay = (ROLE / "tasks/matrix-overlay.yml").read_text()
    audit = (ROLE / "tasks/matrix-overlay-verify.yml").read_text()
    assert "import_tasks: matrix-overlay-verify.yml" in normal
    assert "import_tasks: matrix-overlay.yml" in upgrade
    assert "--keep-stash" in upgrade
    assert "--no-gateway-restart" in upgrade
    assert "hermes_legacy_patch_blobs" in upgrade
    assert "a7d53d905f" in upgrade
    assert "ansible.builtin.copy" in overlay
    assert "ansible.builtin.command" in overlay
    assert "apply" in overlay
    assert "apply" in audit
    assert "ansible.builtin.copy" not in audit


def _mcp_fact(task_path, task_name, fact_name):
    tasks = yaml.safe_load(task_path.read_text())
    task = next(item for item in tasks if item.get("name") == task_name)
    return task["ansible.builtin.set_fact"][fact_name]


def test_flux_mcp_uses_only_the_existing_readonly_identity():
    config = _mcp_fact(
        ROLE / "tasks/flux-mcp.yml",
        "Define the Flux MCP read-only configuration",
        "hermes_flux_mcp_config",
    )
    assert config["command"].endswith("/flux-operator-mcp")
    assert "--read-only=true" in config["args"]
    assert "--mask-secrets=true" in config["args"]
    assert config["env"] == {
        "KUBECONFIG": "{{ hermes_flux_mcp_kubeconfig_file }}"
    }
    assert config["tools"]["include"] == [
        "get_flux_instance",
        "trace_kubernetes_resource",
        "get_kubernetes_metrics",
    ]
    assert config["tools"]["resources"] is False
    assert config["tools"]["prompts"] is False
    assert config["sampling"] == {"enabled": False}
    assert config["elicitation"] == {"enabled": False}
    task_text = (ROLE / "tasks/flux-mcp.yml").read_text()
    assert "system:masters" not in task_text
    assert "--kube-insecure-skip-tls-verify" not in task_text
    assert "--tool-call-log-file" not in task_text


def test_grafana_mcp_has_exact_server_and_client_tool_allowlists():
    config = _mcp_fact(
        ROLE / "tasks/grafana-mcp.yml",
        "Define the read-only, scope-limited Grafana MCP configuration",
        "hermes_grafana_mcp_config",
    )
    argv = config["args"]
    assert config["command"].endswith("/mcp-grafana")
    for flag in (
        "--disable-write",
        "--usage-stats=disabled",
        "--disable-api",
        "--disable-loki",
        "--disable-dsquery",
        "--disable-rendering",
        "--disable-assistant",
    ):
        assert flag in argv
    assert "--grafana-timeout=15s" in argv
    assert config["tools"]["include"] == ["list_datasources", "query_prometheus"]
    assert config["env"] == {
        "GRAFANA_URL": "https://{{ grafana_tailnet_hostname }}",
        "GRAFANA_SERVICE_ACCOUNT_TOKEN_FILE": "{{ hermes_grafana_mcp_token_file }}",
    }
    assert config["sampling"] == {"enabled": False}
    assert config["elicitation"] == {"enabled": False}

    policy = yaml.safe_load((ROLE / "files/grafana-mcp-tools.yaml").read_text())
    assert policy["tools"]["categories"] == ["datasource", "prometheus"]
    assert policy["tools"]["mode"] == "read-only"
    assert policy["tools"]["query"] is True
    assert set(policy["tools"]["deny"]) == {
        "get_datasource",
        "check_datasources_health",
        "list_prometheus_metric_metadata",
        "list_prometheus_metric_names",
        "list_prometheus_label_names",
        "list_prometheus_label_values",
        "query_prometheus_histogram",
    }


def test_grafana_health_probe_runs_in_check_mode():
    tasks = yaml.safe_load((ROLE / "tasks/grafana-mcp.yml").read_text())
    health = next(
        task for task in tasks
        if task["name"] == "Verify the existing Grafana endpoint with normal TLS validation"
    )
    assert health["check_mode"] is False
    assert health["changed_when"] is False
    assert health["no_log"] is True
    assert health["ansible.builtin.uri"]["method"] == "GET"
    assert health["ansible.builtin.uri"]["validate_certs"] is True


def test_mcp_artifact_pins_are_reviewed_and_official():
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    assert defaults["hermes_flux_mcp_version"] == "0.64.0"
    assert defaults["hermes_flux_mcp_sha256"] == (
        "a015f82107ddf05f0d8b2d191fa14f5af6b9d219e347182d3e5e2d258e02f791"
    )
    assert defaults["hermes_grafana_mcp_version"] == "2.5.0"
    assert defaults["hermes_grafana_mcp_sha256"] == (
        "2a511da7c2dd27ee734b4d65aae86b13551dbbdc2507554575cc6a4b8fe0643c"
    )
    assert "hermes_grafana_mcp_token_file" not in defaults


def test_mcp_playbooks_remain_opt_in():
    normal = (ANSIBLE / "playbook.yml").read_text()
    main = (ROLE / "tasks/main.yml").read_text()
    for name in ("hermes-flux-mcp.yml", "hermes-grafana-mcp.yml"):
        play = yaml.safe_load((ANSIBLE / name).read_text())
        assert len(play) == 1 and play[0]["hosts"] == "control"
        assert name not in normal
    assert "flux-mcp" not in main
    assert "grafana-mcp" not in main


def test_mcp_check_mode_reports_plan_without_fetching_or_writing_artifacts():
    artifact_tasks = {
        "flux-mcp.yml": {
            "Create the versioned Flux MCP install directory",
            "Download the official checksum-pinned Flux MCP ARM64 release",
            "Extract the verified Flux MCP release",
            "Secure the official Flux MCP executable",
            "Verify the installed Flux MCP release",
            "Require the reviewed Flux MCP version",
        },
        "grafana-mcp.yml": {
            "Create the versioned Grafana MCP install directory",
            "Download the official checksum-pinned Grafana MCP ARM64 release",
            "Extract the verified Grafana MCP release",
            "Secure the official Grafana MCP executable",
            "Verify the installed Grafana MCP release",
            "Require the reviewed Grafana MCP version",
            "Install the exact server-side Grafana MCP tool policy",
        },
    }
    for filename, names in artifact_tasks.items():
        tasks = yaml.safe_load((ROLE / "tasks" / filename).read_text())
        by_name = {task["name"]: task for task in tasks}
        for name in names:
            assert by_name[name]["when"] == "not ansible_check_mode"
        report = next(
            task for task in tasks
            if task["name"].startswith("Report the checksum-pinned")
        )
        assert report["when"] == "ansible_check_mode"


def test_hermes_release_verification_pins_the_same_commit_as_ci():
    import re

    update = (ROLE / "tasks/release-update.yml").read_text()
    verify = (ROLE / "tasks/release-verify.yml").read_text()
    workflow = (ANSIBLE.parent / ".github/workflows/hermes-matrix-compat.yml").read_text()
    [commit] = re.findall(r"hermes_expected_sha == '([0-9a-f]{40})'", update)
    assert f"hermes_local_release_revision.stdout | trim == '{commit}'" in verify
    assert "refs/tags/{{ hermes_release_version }}^{commit}" in verify
    assert 'rev-parse --verify "$ref^{commit}"' in workflow
    assert f'test "$commit" = "{commit}"' in workflow
    assert "describe --tags" not in workflow
    overlay = (ROLE / "tasks/matrix-overlay-verify.yml").read_text()
    version = yaml.safe_load((ANSIBLE / "group_vars/all/versions.yml").read_text())["hermes_release_version"]
    assert f"hermes_release_version == '{version}'" in overlay
    assert f"adapter-{version}.patch" in workflow
    [adapter] = re.findall(r"hermes_matrix_adapter_blob.stdout == '([0-9a-f]{40})'", overlay)
    assert f'git hash-object plugins/platforms/matrix/adapter.py)" = "{adapter}"' in workflow
    assert f"hermes_before_sha.stdout | trim == '{commit}'" in update
    assert f"hermes_legacy_patch_blobs.results[0].stdout == '{adapter}'" in update
