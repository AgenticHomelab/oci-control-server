"""Render Grafana provisioning and execute its actual PromQL against synthetic data."""
from pathlib import Path
import re
import subprocess

from jinja2 import Environment, StrictUndefined
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/observability"
TARGETS = {"authentik": 30, "matrix": 50, "immich": 30}
GIB = 1024**3


@pytest.fixture(scope="module")
def group():
    template = (ROLE / "templates/cnpg-alerts.yml.j2").read_text()
    rendered = Environment(undefined=StrictUndefined, trim_blocks=True).from_string(template).render()
    config = yaml.safe_load(rendered)
    assert set(config) == {"apiVersion", "groups"} and config["apiVersion"] == 1
    group, = config["groups"]
    assert (group["orgId"], group["folder"], group["name"], group["interval"]) == (1, "Talos", "talos-cnpg", "1m")
    return group


def test_provisioned_with_existing_datasource_and_handler():
    tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    directory = "/etc/grafana/provisioning/alerting"
    assert any({"path": directory, "owner": "root", "group": "grafana", "mode": "0750"} in task.get("loop", [])
               for task in tasks if task.get("name") == "Create owned configuration and data directories")
    task, = [task for task in tasks if task.get("ansible.builtin.template", {}).get("src") == "cnpg-alerts.yml.j2"]
    assert task["ansible.builtin.template"] == {
        "src": "cnpg-alerts.yml.j2", "dest": directory + "/cnpg.yml",
        "owner": "root", "group": "grafana", "mode": "0640",
    }
    assert task["notify"] == "Restart observability Grafana"
    assert any(item["name"] == task["notify"] for item in yaml.safe_load((ROLE / "handlers/main.yml").read_text()))
    assert "tests/test_cnpg_alerts.py" in (ROOT / ".github/workflows/validate.yml").read_text()


def test_rule_contract(group):
    datasource, = yaml.safe_load((ROLE / "files/datasource.yml").read_text())["datasources"]
    expected = {f"cnpg-{ns}-{key}" for ns in TARGETS for key in ("archive", "backup", "wal", "storage", "coverage")}
    assert len(group["rules"]) == len(expected) == len({r["title"] for r in group["rules"]})
    for rule in group["rules"]:
        uid = rule["uid"]
        assert re.fullmatch(r"[a-z0-9-]{1,40}", uid)
        expected.remove(uid)
        _, ns, key = uid.split("-")
        warning = key in ("coverage", "storage")
        assert rule["labels"] == {"cluster": "talos-home", "namespace": ns, "cnpg_cluster": ns + "-postgres",
                                  "severity": "warning" if warning else "critical"}
        assert rule["for"] == ("10m" if warning else "5m")
        assert not rule["isPaused"] and "notification_settings" not in rule
        assert rule["noDataState"] == "Alerting" and rule["execErrState"] == "Error"
        query, condition = rule["data"]
        assert query["datasourceUid"] == datasource["uid"] == query["model"]["datasource"]["uid"]
        assert query["model"]["instant"] and not query["model"]["range"]
        assert query["relativeTimeRange"] == {"from": 600, "to": 0}
        assert condition["datasourceUid"] == "__expr__"
        assert condition["model"]["type"] == "threshold"
        assert condition["refId"] == rule["condition"] == condition["model"]["refId"]
        assert condition["model"]["expression"] == query["refId"] == query["model"]["refId"]
        assert condition["model"]["conditions"][0]["evaluator"] == {"type": "gt", "params": [0]}
        for selector in re.findall(r"\{([^{}]+)\}", query["model"]["expr"]):
            assert f'cluster="talos-home",job="talos/cnpg",namespace="{ns}"' in selector


def series(ns, scenario):
    """Samples at 48h. Include replicas, multiple databases and a former primary."""
    capacity = TARGETS[ns] * GIB
    for i in range(2 if scenario == "missing-instance" else 3):
        def sample(metric, value, extra=""):
            labels = f'cluster="talos-home",job="talos/cnpg",namespace="{ns}",instance="{i}"'
            return {"series": metric + "{" + labels + extra + "}", "values": f"{value}x2880"}

        yield sample("cnpg_collector_up", 1)
        yield sample("cnpg_pg_replication_in_recovery", int(i != 0))
        yield sample("cnpg_pg_stat_archiver_last_archived_time", 100)
        yield sample("cnpg_pg_stat_archiver_last_failed_time", 101 if i == 1 or scenario == "failure" else -1)
        yield sample("cnpg_collector_pg_wal_archive_status", int(i == 2 and scenario == "backlog"), ',value="ready"')
        wal = capacity // 2 if scenario == "wal" and i == 1 else GIB
        yield sample("cnpg_collector_pg_wal", wal, ',value="size"')
        size = capacity * 4 // 5 - 2 * GIB if scenario == "storage" and i == 2 else GIB
        yield sample("cnpg_pg_database_size_bytes", size, ',datname="app"')
        yield sample("cnpg_pg_database_size_bytes", GIB, ',datname="other"')
        if scenario != "missing-backup":
            yield sample("barman_cloud_cloudnative_pg_io_last_available_backup_timestamp",
                         0 if scenario == "zero" else 79000 if scenario == "stale" else 160000)


def test_queries_with_promtool(group, tmp_path):
    cases = []
    for scenario, fires in [
        ("healthy", None), ("failure", "archive"), ("backlog", "archive"),
        ("stale", "backup"), ("zero", "backup"), ("missing-backup", "backup"),
        ("wal", "wal"), ("storage", "storage"), ("missing-instance", "coverage"),
    ]:
        cases.append({
            "name": scenario, "interval": "1m",
            "input_series": [item for ns in TARGETS for item in series(ns, scenario)],
            "promql_expr_test": [
                {"expr": rule["data"][0]["model"]["expr"], "eval_time": "48h",
                 "exp_samples": [{"labels": "{}", "value": int(rule["uid"].split("-")[-1] == fires)}]}
                for rule in group["rules"]
            ],
        })
    test_file = tmp_path / "cnpg.yml"
    test_file.write_text(yaml.safe_dump({"tests": cases}))
    subprocess.run(["promtool", "test", "rules", str(test_file)], check=True)
