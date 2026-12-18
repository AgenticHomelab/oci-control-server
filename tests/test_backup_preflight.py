"""Regression coverage for backup preflight and host health monitoring."""

import importlib.machinery
import importlib.util
import hashlib
import json
import shlex
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
import zipfile
from unittest.mock import patch

import yaml
from jinja2 import Environment

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "ansible/roles/omni/templates/omni-offsite-backup.j2"
OMNI_COMPOSE_TEMPLATE = ROOT / "ansible/roles/omni/templates/compose.yaml.j2"
OMNI_BACKUP_TEMPLATE = ROOT / "ansible/roles/omni/templates/omni-backup.j2"
OMNI_REPAIR_PLAYBOOK = ROOT / "ansible/omni-embedded-etcd-backup.yml"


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


class OmniEmbeddedEtcdTlsContractTest(unittest.TestCase):
    def test_compose_exposes_embedded_etcd_tls_without_public_listener(self):
        compose = OMNI_COMPOSE_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn(
            "/opt/omni/secrets/embedded-etcd.crt:/run/secrets/embedded-etcd.crt:ro",
            compose,
        )
        self.assertIn(
            "/opt/omni/secrets/embedded-etcd.key:/run/secrets/embedded-etcd.key:ro",
            compose,
        )
        self.assertIn(
            "--etcd-embedded-cert-path=/run/secrets/embedded-etcd.crt", compose
        )
        self.assertIn(
            "--etcd-embedded-key-path=/run/secrets/embedded-etcd.key", compose
        )
        self.assertIn("--etcd-endpoints=https://127.0.0.1:2379", compose)
        self.assertIn("--bind-addr=127.0.0.1:8080", compose)
        self.assertNotIn("--etcd-endpoints=http://0.0.0.0:2379", compose)

    def test_host_backup_uses_matching_tls_client_material(self):
        backup = OMNI_BACKUP_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("readonly ETCD_ENDPOINT=https://127.0.0.1:2379", backup)
        self.assertIn(
            "readonly ETCD_CACERT=/opt/omni/secrets/embedded-etcd.crt", backup
        )
        self.assertIn("readonly ETCD_CERT=/opt/omni/secrets/embedded-etcd.crt", backup)
        self.assertIn("readonly ETCD_KEY=/opt/omni/secrets/embedded-etcd.key", backup)
        self.assertIn("--insecure-transport=false", backup)
        self.assertIn('Missing embedded etcd TLS file:', backup)
        self.assertNotIn("readonly ETCD_ENDPOINT=http://127.0.0.1:2379", backup)

    def test_repair_entrypoint_is_scoped_and_reconciles_all_required_layers(self):
        playbook = OMNI_REPAIR_PLAYBOOK.read_text(encoding="utf-8")
        self.assertIn("serial: 1", playbook)
        self.assertIn("inventory_hostname == 'control-01'", playbook)
        self.assertIn("ansible_play_hosts_all | length == 1", playbook)
        self.assertIn("omni_embedded_etcd_backup_repair_approved", playbook)
        [repair] = yaml.safe_load(playbook)
        self.assertEqual(
            [task["ansible.builtin.import_role"] for task in repair["tasks"]],
            [
                {"name": "omni", "tasks_from": name}
                for name in ("directories", "configuration", "runtime", "backup-local")
            ],
        )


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


class HermesOffsiteBackupRetryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hermes-offsite-retry-")
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.offsite_staging = self.root / "offsite-staging"
        self.hermes_staging = self.root / "hermes-staging"
        self.omni_backups = self.root / "omni-backups"
        self.local_backups = self.root / "local-hermes-backups"
        self.remote = self.root / "remote-objects"
        for directory in (
            self.offsite_staging,
            self.hermes_staging,
            self.omni_backups,
            self.local_backups,
            self.remote,
        ):
            directory.mkdir(mode=0o700)

        self.recipient = self.root / "backup-age-recipient"
        self.recipient.write_text("synthetic-recipient-not-a-key\n", encoding="utf-8")
        self.plan = self.root / "hermes-plan.json"
        self.hermes_log = self.root / "hermes-attempts.jsonl"
        self.age_log = self.root / "age-calls.jsonl"
        self.oci_log = self.root / "oci-calls.jsonl"
        self._write_omni_archive()
        self._install_command_stubs()
        self._render_script()

        self.env = os.environ.copy()
        self.env.update(
            {
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "FAKE_HERMES_PLAN": str(self.plan),
                "FAKE_HERMES_LOG": str(self.hermes_log),
                "FAKE_AGE_LOG": str(self.age_log),
                "FAKE_OCI_LOG": str(self.oci_log),
                "FAKE_REMOTE": str(self.remote),
            }
        )

    def tearDown(self):
        self.temp.cleanup()

    def _render_script(self):
        environment = Environment()
        environment.filters["quote"] = shlex.quote
        rendered = environment.from_string(TEMPLATE.read_text(encoding="utf-8")).render(
            omni_offsite_backup_target="oci",
            truenas_backup_bucket="unused-test-bucket",
            omni_offsite_backup_bucket="test-bucket",
            omni_offsite_backup_namespace="test-namespace",
            omni_offsite_backup_region="test-region",
            hermes_offsite_snapshot_local_retention=2,
        )
        substitutions = {
            "/opt/oci-cli/bin/oci": self.bin / "oci",
            "/usr/bin/age": self.bin / "age",
            "/etc/oci-control-server/backup-age-recipient": self.recipient,
            "/opt/omni/backups": self.omni_backups,
            "/var/lib/oci-control-server/offsite-staging": self.offsite_staging,
            "/home/hermes/.hermes/backups/offsite": self.local_backups,
            "/var/lib/oci-control-server-hermes-staging": self.hermes_staging,
            "/home/hermes/.local/bin/hermes": self.bin / "hermes",
        }
        for original, replacement in substitutions.items():
            rendered = rendered.replace(original, str(replacement))
        self.script = self.root / "omni-offsite-backup"
        self.script.write_text(rendered, encoding="utf-8")
        self.script.chmod(0o700)
        syntax = subprocess.run(
            ["bash", "-n", str(self.script)], capture_output=True, text=True, check=False
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def _write_executable(self, path, content):
        path.write_text(textwrap.dedent(content), encoding="utf-8")
        path.chmod(0o700)

    def _install_command_stubs(self):
        self._write_executable(
            self.bin / "runuser",
            """\
            #!/bin/sh
            if [ "$1" = "--user" ]; then
                shift 3
            fi
            "$@"
            """,
        )
        self._write_executable(
            self.bin / "etcdctl",
            """\
            #!/bin/sh
            exit 0
            """,
        )
        self._write_executable(
            self.bin / "sqlite3",
            """\
            #!/bin/sh
            printf 'ok\\n'
            """,
        )
        self._write_executable(
            self.bin / "sleep",
            """\
            #!/bin/sh
            exit 0
            """,
        )
        self._write_executable(
            self.bin / "age",
            """\
            #!/usr/bin/env python3
            import json
            import os
            from pathlib import Path
            import shutil
            import sys

            args = sys.argv[1:]
            source = Path(args[-1])
            output = Path(args[args.index("--output") + 1])
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, output)
            with Path(os.environ["FAKE_AGE_LOG"]).open("a", encoding="utf-8") as log:
                log.write(json.dumps({"source": str(source), "output": str(output)}) + "\\n")
            """,
        )
        self._write_executable(
            self.bin / "oci",
            """\
            #!/usr/bin/env python3
            import json
            import os
            from pathlib import Path
            import shutil
            import sys

            args = sys.argv[1:]
            operation = args[args.index("object") + 1]
            name = args[args.index("--name") + 1]
            file_arg = Path(args[args.index("--file") + 1])
            remote = Path(os.environ["FAKE_REMOTE"]) / name.replace("/", "__")
            remote.parent.mkdir(parents=True, exist_ok=True)
            if operation == "put":
                shutil.copyfile(file_arg, remote)
            elif operation == "get":
                shutil.copyfile(remote, file_arg)
                corrupt_prefix = os.environ.get("FAKE_OCI_CORRUPT_PREFIX", "")
                if corrupt_prefix and name.startswith(corrupt_prefix):
                    with file_arg.open("ab") as retrieved:
                        retrieved.write(b"corrupt-readback")
            else:
                raise SystemExit(f"unexpected OCI operation: {operation}")
            with Path(os.environ["FAKE_OCI_LOG"]).open("a", encoding="utf-8") as log:
                log.write(json.dumps({"operation": operation, "name": name}) + "\\n")
            """,
        )
        self._write_executable(
            self.bin / "hermes",
            """\
            #!/usr/bin/env python3
            import json
            import os
            from pathlib import Path
            import sys
            import zipfile

            plan = json.loads(Path(os.environ["FAKE_HERMES_PLAN"]).read_text(encoding="utf-8"))
            log_path = Path(os.environ["FAKE_HERMES_LOG"])
            records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()] if log_path.exists() else []
            index = len(records)
            item = plan[index]
            args = sys.argv[1:]
            archive = Path(args[args.index("--output") + 1])
            previous_exists = Path(records[-1]["archive"]).exists() if records else False
            archive.parent.mkdir(parents=True, exist_ok=True)
            kind = item.get("archive", "valid")
            if kind == "valid":
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
                    output.writestr("config.yaml", "model: synthetic\\n")
            elif kind == "empty":
                with zipfile.ZipFile(archive, "w"):
                    pass
            elif kind == "corrupt":
                archive.write_bytes(b"not a ZIP archive")
            elif kind == "partial":
                archive.write_bytes(b"partial Hermes output")
            else:
                raise SystemExit(f"unknown fake archive kind: {kind}")
            record = {
                "archive": str(archive),
                "stage": str(archive.parent),
                "previous_archive_exists": previous_exists,
                "exit": item["exit"],
                "kind": kind,
            }
            with log_path.open("a", encoding="utf-8") as log:
                log.write(json.dumps(record) + "\\n")
            if item["exit"]:
                print(f"synthetic Hermes failure {item['exit']}", file=sys.stderr)
            raise SystemExit(item["exit"])
            """,
        )

    def _write_omni_archive(self):
        contents = {
            "omni-etcd.snapshot": b"synthetic etcd snapshot",
            "omni-sqlite.db": b"synthetic sqlite snapshot",
        }
        source = self.root / "omni-input"
        source.mkdir()
        for name, payload in contents.items():
            (source / name).write_bytes(payload)
        checksums = "".join(
            f"{hashlib.sha256(payload).hexdigest()}  {name}\n"
            for name, payload in contents.items()
        )
        (source / "SHA256SUMS").write_text(checksums, encoding="utf-8")
        archive = self.omni_backups / "omni-backup-20261206T000000Z.tar.gz"
        with tarfile.open(archive, "w:gz") as output:
            for item in source.iterdir():
                output.add(item, arcname=item.name)

    def _set_hermes_plan(self, attempts):
        self.plan.write_text(json.dumps(attempts), encoding="utf-8")

    def _run(self, *, extra_env=None):
        env = self.env.copy()
        env.update(extra_env or {})
        return subprocess.run(
            ["bash", str(self.script)],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

    @staticmethod
    def _records(path):
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def test_successful_first_attempt_validates_uploads_and_applies_retention(self):
        self._set_hermes_plan([{"exit": 0, "archive": "valid"}])
        old = []
        for index in range(3):
            archive = self.local_backups / f"hermes-backup-old-{index}.zip"
            archive.write_bytes(f"old-{index}".encode())
            os.utime(archive, (1_700_000_000 + index, 1_700_000_000 + index))
            old.append(archive)

        result = self._run()

        self.assertEqual(result.returncode, 0, result.stderr)
        attempts = self._records(self.hermes_log)
        self.assertEqual(len(attempts), 1)
        self.assertTrue(zipfile.is_zipfile(self.local_backups / Path(attempts[0]["archive"]).name))
        hermes_uploads = [
            row for row in self._records(self.oci_log)
            if row["operation"] == "put" and row["name"].startswith("hermes/")
        ]
        self.assertEqual(len(hermes_uploads), 1)
        hermes_operations = [
            row["operation"] for row in self._records(self.oci_log)
            if row["name"].startswith("hermes/")
        ]
        self.assertEqual(hermes_operations, ["put", "get"])
        omni_operations = [
            row["operation"] for row in self._records(self.oci_log)
            if row["name"].startswith("omni/")
        ]
        self.assertEqual(omni_operations, ["put", "get"])
        self.assertEqual(len(self._records(self.age_log)), 2)
        local_archives = sorted(self.local_backups.glob("hermes-backup-*.zip"))
        self.assertEqual(len(local_archives), 2)
        self.assertTrue(old[2].exists())
        self.assertFalse(old[0].exists())
        self.assertFalse(old[1].exists())
        self.assertEqual(list(self.hermes_staging.iterdir()), [])
        self.assertEqual(list(self.offsite_staging.iterdir()), [])

    def test_failed_first_attempt_retries_once_with_fresh_staging(self):
        self._set_hermes_plan(
            [{"exit": 7, "archive": "partial"}, {"exit": 0, "archive": "valid"}]
        )

        result = self._run()

        self.assertEqual(result.returncode, 0, result.stderr)
        attempts = self._records(self.hermes_log)
        self.assertEqual(len(attempts), 2)
        self.assertNotEqual(attempts[0]["stage"], attempts[1]["stage"])
        self.assertNotEqual(attempts[0]["archive"], attempts[1]["archive"])
        self.assertFalse(attempts[1]["previous_archive_exists"])
        self.assertIn("retrying once with fresh staging", result.stderr)
        hermes_uploads = [
            row for row in self._records(self.oci_log)
            if row["operation"] == "put" and row["name"].startswith("hermes/")
        ]
        self.assertEqual(len(hermes_uploads), 1)
        self.assertTrue(zipfile.is_zipfile(next(self.local_backups.glob("hermes-backup-*.zip"))))

    def test_invalid_first_archive_retries_and_publishes_only_valid_second(self):
        self._set_hermes_plan(
            [{"exit": 0, "archive": "corrupt"}, {"exit": 0, "archive": "valid"}]
        )

        result = self._run()

        self.assertEqual(result.returncode, 0, result.stderr)
        attempts = self._records(self.hermes_log)
        self.assertEqual(len(attempts), 2)
        self.assertFalse(attempts[1]["previous_archive_exists"])
        self.assertIn("ZIP integrity validation failed", result.stderr)
        hermes_age_inputs = [
            row for row in self._records(self.age_log)
            if Path(row["source"]).name.startswith("hermes-backup-")
        ]
        self.assertEqual(len(hermes_age_inputs), 1)
        self.assertTrue(zipfile.is_zipfile(next(self.local_backups.glob("hermes-backup-*.zip"))))

    def test_two_native_failures_return_second_hermes_exit_status_without_hermes_upload(self):
        self._set_hermes_plan(
            [{"exit": 7, "archive": "partial"}, {"exit": 23, "archive": "partial"}]
        )

        result = self._run()

        self.assertEqual(result.returncode, 23, result.stderr)
        attempts = self._records(self.hermes_log)
        self.assertEqual(len(attempts), 2)
        self.assertFalse(attempts[1]["previous_archive_exists"])
        self.assertIn("failed after two attempts", result.stderr)
        hermes_uploads = [
            row for row in self._records(self.oci_log)
            if row["operation"] == "put" and row["name"].startswith("hermes/")
        ]
        self.assertEqual(hermes_uploads, [])
        self.assertEqual(list(self.local_backups.glob("hermes-backup-*.zip")), [])
        self.assertEqual(list(self.hermes_staging.iterdir()), [])
        self.assertEqual(list(self.offsite_staging.iterdir()), [])

    def test_empty_and_invalid_archives_are_rejected_before_encryption_or_upload(self):
        for kind in ("empty", "corrupt"):
            with self.subTest(kind=kind):
                for path in (self.hermes_log, self.age_log, self.oci_log):
                    path.unlink(missing_ok=True)
                for path in self.hermes_staging.iterdir():
                    if path.is_dir():
                        shutil.rmtree(path)
                    else:
                        path.unlink()
                self._set_hermes_plan(
                    [{"exit": 0, "archive": kind}, {"exit": 0, "archive": kind}]
                )

                result = self._run()

                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(len(self._records(self.hermes_log)), 2)
                self.assertIn("retrying once with fresh staging", result.stderr)
                self.assertIn("failed after two attempts", result.stderr)
                self.assertEqual(
                    [row for row in self._records(self.age_log)
                     if Path(row["source"]).name.startswith("hermes-backup-")],
                    [],
                )
                self.assertEqual(
                    [row for row in self._records(self.oci_log)
                     if row["operation"] == "put" and row["name"].startswith("hermes/")],
                    [],
                )
                self.assertEqual(list(self.local_backups.glob("hermes-backup-*.zip")), [])
                self.assertEqual(list(self.hermes_staging.iterdir()), [])
                self.assertEqual(list(self.offsite_staging.iterdir()), [])

    def test_hermes_remote_checksum_mismatch_still_fails_without_local_publication(self):
        self._set_hermes_plan([{"exit": 0, "archive": "valid"}])
        old = self.local_backups / "hermes-backup-old.zip"
        old.write_bytes(b"preserve prior local point")

        result = self._run(extra_env={"FAKE_OCI_CORRUPT_PREFIX": "hermes/"})

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Failed to upload and verify hermes/", result.stderr)
        self.assertEqual(len(self._records(self.hermes_log)), 1)
        self.assertEqual(list(self.local_backups.iterdir()), [old])
        self.assertTrue(old.exists())
        self.assertEqual(list(self.hermes_staging.iterdir()), [])
        self.assertEqual(list(self.offsite_staging.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
