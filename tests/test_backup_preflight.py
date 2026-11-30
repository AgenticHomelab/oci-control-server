"""Regression coverage for backup preflight and host health monitoring."""

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml
from jinja2 import Environment

ROOT = Path(__file__).resolve().parents[1]


def ansible_bool(value):
    if isinstance(value, bool):
        return value
    return str(value).lower() in {"1", "true", "yes", "on"}


class BackupPreflightTest(unittest.TestCase):
    def test_omitted_enable_flag_stops_before_any_backup_mutation(self):
        ansible_playbook = shutil.which("ansible-playbook")
        if ansible_playbook is None:
            self.skipTest("ansible-playbook is unavailable")

        with tempfile.TemporaryDirectory(prefix="omni-backup-preflight-") as temp_dir:
            temp = Path(temp_dir)
            artifact_names = (
                "omni-offsite-backup.service",
                "omni-offsite-backup",
                "backup-age-recipient",
            )
            for existing_artifact in artifact_names:
                with self.subTest(existing_artifact=existing_artifact):
                    fixture = temp / existing_artifact
                    fixture.touch()
                    paths = {name: str(temp / name) for name in artifact_names}
                    playbook = [{
                        "hosts": "localhost",
                        "connection": "local",
                        "gather_facts": False,
                        "vars": {
                            # Match the production host default while leaving
                            # OMNI_OFFSITE_BACKUP_ENABLED absent from the env.
                            "omni_offsite_backup_enabled": (
                                "{{ lookup('ansible.builtin.env', "
                                "'OMNI_OFFSITE_BACKUP_ENABLED') "
                                "| default('false', true) | bool }}"
                            ),
                            "omni_offsite_backup_service_path": paths[artifact_names[0]],
                            "omni_offsite_backup_script_path": paths[artifact_names[1]],
                            "omni_offsite_backup_recipient_path": paths[artifact_names[2]],
                        },
                        "tasks": [{
                            "name": "Exercise the production backup task list",
                            "ansible.builtin.include_tasks": str(
                                ROOT / "ansible/roles/omni/tasks/backup.yml"
                            ),
                        }],
                    }]
                    playbook_path = temp / f"preflight-{artifact_names.index(existing_artifact)}.yml"
                    playbook_path.write_text(yaml.safe_dump(playbook, sort_keys=False))
                    env = dict(os.environ)
                    env.pop("OMNI_OFFSITE_BACKUP_ENABLED", None)

                    result = subprocess.run(
                        [ansible_playbook, "-i", "localhost,", str(playbook_path), "--check"],
                        cwd=ROOT,
                        env=env,
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )

                    output = result.stdout + result.stderr
                    self.assertNotEqual(result.returncode, 0, output)
                    self.assertIn("Existing off-host backup artifacts detected", output)
                    self.assertNotIn("TASK [Install Omni backup tools]", output)
                    self.assertNotIn("TASK [Install Omni backup script]", output)
                    self.assertNotIn("TASK [Install Omni backup service]", output)
                    fixture.unlink()


class ControlHealthMonitoringTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = ROOT / "ansible/roles/monitoring/files/control-health"
        loader = importlib.machinery.SourceFileLoader("control_health", str(script))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        if spec is None:
            raise RuntimeError("could not load control-health")
        cls.health = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.health)

        template_path = ROOT / "ansible/roles/monitoring/templates/health.json.j2"
        cls.template = Environment().from_string(template_path.read_text())
        cls.template.environment.filters["bool"] = ansible_bool

    def render_health_config(self, grafana_expected=None):
        context = {
            "omni_hostname": "omni.example.invalid",
            "tailscale_ipv4_address": "192.0.2.10",
            "hermes_hostname": "hermes.example.invalid",
            "omni_kube_hostname": "kube.example.invalid",
            "omni_api_hostname": "api.example.invalid",
            "omni_api_bind_address": "127.0.0.1",
            "omni_certificate_name": "omni.example.invalid",
            "omni_offsite_backup_enabled": True,
        }
        if grafana_expected is not None:
            context["control_health_grafana_backup_expected"] = grafana_expected
        return json.loads(self.template.render(**context))

    def test_optional_grafana_backup_is_absent_by_default(self):
        config = self.render_health_config()

        self.assertNotIn("grafana-offsite-backup.timer", config["scheduled_timers"])
        self.assertNotIn("grafana-offsite-backup.service", config["scheduled_services"])

    def test_expected_grafana_backup_configures_timer_and_recent_success_check(self):
        control_vars = yaml.safe_load(
            (ROOT / "ansible/group_vars/control.yml").read_text()
        )
        self.assertIs(control_vars["control_health_grafana_backup_expected"], True)
        config = self.render_health_config(
            control_vars["control_health_grafana_backup_expected"]
        )

        self.assertIn("grafana-offsite-backup.timer", config["scheduled_timers"])
        self.assertIn("grafana-offsite-backup.service", config["scheduled_services"])

        with patch.object(self.health, "recent_success", return_value=False) as recent:
            failures = self.health.check_scheduled_services(
                config["scheduled_services"], config["backup_hours"]
            )

        recent.assert_any_call("grafana-offsite-backup.service", config["backup_hours"])
        self.assertTrue(
            any("grafana-offsite-backup.service" in failure for failure in failures)
        )

    def test_configured_backup_timer_must_be_active_and_enabled(self):
        def command(args, **kwargs):
            if (
                args[1:3] == ["is-active", "--quiet"]
                and args[-1] == "grafana-offsite-backup.timer"
            ):
                return subprocess.CompletedProcess(args, 1, "inactive", "")
            if (
                args[1:3] == ["is-enabled", "--quiet"]
                and args[-1] == "grafana-offsite-backup.timer"
            ):
                return subprocess.CompletedProcess(args, 1, "disabled", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        with patch.object(self.health, "command", side_effect=command):
            failures = self.health.check_scheduled_timers(
                ["grafana-offsite-backup.timer"]
            )

        self.assertEqual(len(failures), 2)
        self.assertTrue(
            all("grafana-offsite-backup.timer" in failure for failure in failures)
        )

    def test_content_scope_tag_selects_only_health_files(self):
        ansible_playbook = shutil.which("ansible-playbook")
        if ansible_playbook is None:
            self.skipTest("ansible-playbook is unavailable")

        result = subprocess.run(
            [
                ansible_playbook,
                "-i", "inventory.ini.example",
                "playbook.yml",
                "--tags", "control_health_content",
                "--list-tasks",
            ],
            cwd=ROOT / "ansible",
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)

        selected = [
            line
            for line in output.splitlines()
            if "monitoring :" in line and "TAGS:" in line
        ]
        self.assertEqual(len(selected), 3, output)
        for task in (
            "Ensure health configuration directory exists",
            "Install read-only health probe",
            "Configure health probes",
        ):
            self.assertIn(f"monitoring : {task}", output)
        for task in (
            "Install health units",
            "Create failure hook directories",
            "Install failure hooks",
            "Enable health timer without restarting production services",
            "Configure host",
            "Configure edge services",
        ):
            self.assertNotIn(task, output)


if __name__ == "__main__":
    unittest.main()
