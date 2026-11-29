"""Regression coverage for fail-closed Omni off-host backup preflight."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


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


if __name__ == "__main__":
    unittest.main()
