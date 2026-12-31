"""Offline tests for Talos core Grafana alerts and protected SMTP provisioning."""
from pathlib import Path
import re
import shutil
import subprocess

from jinja2 import Environment, StrictUndefined
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/observability"
EXPECTED_UIDS = {
    "talos-node-not-ready",
    "talos-deployment-unavailable",
    "talos-statefulset-unavailable",
    "talos-pod-crashloop",
    "talos-flux-not-ready",
    "talos-metrics-absent",
}


@pytest.fixture(scope="module")
def group():
    template = (ROLE / "templates/talos-core-alerts.yml.j2").read_text()
    rendered = Environment(undefined=StrictUndefined, trim_blocks=True).from_string(template).render()
    config = yaml.safe_load(rendered)
    assert set(config) == {"apiVersion", "groups"} and config["apiVersion"] == 1
    (grp,) = config["groups"]
    assert (grp["orgId"], grp["folder"], grp["name"], grp["interval"]) == (1, "Talos", "talos-core", "1m")
    return grp


def test_talos_core_alerts_contract(group):
    (datasource,) = yaml.safe_load((ROLE / "files/datasource.yml").read_text())["datasources"]
    uids = {r["uid"] for r in group["rules"]}
    assert uids == EXPECTED_UIDS
    for rule in group["rules"]:
        assert re.fullmatch(r"[a-z0-9-]{1,40}", rule["uid"])
        assert not rule["isPaused"] and "notification_settings" not in rule
        assert rule["execErrState"] == "Error"
        query, condition = rule["data"]
        assert query["datasourceUid"] == datasource["uid"] == query["model"]["datasource"]["uid"]
        assert query["model"]["instant"] and not query["model"]["range"]
        assert condition["datasourceUid"] == "__expr__"
        assert condition["model"]["type"] == "threshold"
        assert condition["model"]["conditions"][0]["evaluator"] == {"type": "gt", "params": [0]}


def test_grafana_smtp_templates_keep_credentials_and_addresses_out_of_git():
    ini_tpl = (ROLE / "templates/grafana.ini.j2").read_text()
    env = Environment(undefined=StrictUndefined, trim_blocks=True)
    env.filters["bool"] = lambda v: v if isinstance(v, bool) else str(v).strip().lower() in ("true", "1", "yes")
    without_smtp = env.from_string(ini_tpl).render(
        observability_grafana_password_file="/etc/oci-control-server/grafana/admin-password",
        observability_smtp_ready=False,
        observability_smtp_password_file="/etc/oci-control-server/smtp/password",
    )
    assert "[smtp]" not in without_smtp

    with_smtp = env.from_string(ini_tpl).render(
        observability_grafana_password_file="/etc/oci-control-server/grafana/admin-password",
        observability_smtp_ready=True,
        observability_smtp_password_file="/etc/oci-control-server/smtp/password",
    )
    assert "[smtp]" in with_smtp
    assert "enabled = true" in with_smtp
    assert "host = $__env{SMTP_HOST}" in with_smtp
    assert "user = $__env{SMTP_USER}" in with_smtp
    assert "password = $__file{/etc/oci-control-server/smtp/password}" in with_smtp
    assert "from_address = $__env{SMTP_FROM}" in with_smtp
    assert "startTLS_policy = MandatoryStartTLS" in with_smtp

    cp_raw = (ROLE / "templates/email-contact-point.yml.j2").read_text()
    cp = yaml.safe_load(cp_raw)
    assert cp["contactPoints"][0]["name"] == "operator-email"
    assert cp["contactPoints"][0]["receivers"][0]["type"] == "email"
    assert cp["contactPoints"][0]["receivers"][0]["settings"]["addresses"] == "${SMTP_TO}"
    assert cp["policies"][0]["receiver"] == "operator-email"


def test_smtp_readiness_fact_handles_missing_and_present_files():
    tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
    fact_task = next(t for t in tasks if t.get("name") == "Determine whether protected operator SMTP configuration is present")
    expr = fact_task["ansible.builtin.set_fact"]["observability_smtp_ready"]
    env = Environment(undefined=StrictUndefined)

    missing = {"results": [{"stat": {"exists": False}}, {"stat": {"exists": False}}]}
    assert env.from_string(expr).render(observability_smtp_files=missing).strip().lower() == "false"

    bad_mode = {
        "results": [
            {"stat": {"exists": True, "isreg": True, "islnk": False, "pw_name": "root", "gr_name": "grafana", "mode": "0644", "size": 32}},
            {"stat": {"exists": True, "isreg": True, "islnk": False, "pw_name": "root", "gr_name": "grafana", "mode": "0640", "size": 32}},
        ]
    }
    assert env.from_string(expr).render(observability_smtp_files=bad_mode).strip().lower() == "false"

    valid = {
        "results": [
            {"stat": {"exists": True, "isreg": True, "islnk": False, "pw_name": "root", "gr_name": "grafana", "mode": "0640", "size": 64}},
            {"stat": {"exists": True, "isreg": True, "islnk": False, "pw_name": "root", "gr_name": "grafana", "mode": "0640", "size": 24}},
        ]
    }
    assert env.from_string(expr).render(observability_smtp_files=valid).strip().lower() == "true"


def _base_healthy_series():
    return [
        {"series": 'up{cluster="talos-home",job="talos/kube-state-metrics",instance="kube-state-metrics"}', "values": "1x30"},
        {"series": 'kube_node_status_condition{cluster="talos-home",node="cp-2",condition="Ready",status="true"}', "values": "1x30"},
        {"series": 'kube_node_status_condition{cluster="talos-home",node="cp-3",condition="Ready",status="true"}', "values": "1x30"},
        {"series": 'kube_node_status_condition{cluster="talos-home",node="cp-4",condition="Ready",status="true"}', "values": "1x30"},
        {"series": 'kube_deployment_spec_replicas{cluster="talos-home",namespace="apps",deployment="web"}', "values": "1x30"},
        {"series": 'kube_deployment_status_replicas_available{cluster="talos-home",namespace="apps",deployment="web"}', "values": "1x30"},
        {"series": 'kube_statefulset_replicas{cluster="talos-home",namespace="alloy",statefulset="alloy"}', "values": "1x30"},
        {"series": 'kube_statefulset_status_replicas_ready{cluster="talos-home",namespace="alloy",statefulset="alloy"}', "values": "1x30"},
        {"series": 'kube_pod_container_status_restarts_total{cluster="talos-home",namespace="apps",pod="web-1",container="web"}', "values": "0x30"},
        {"series": 'flux_resource_info{cluster="talos-home",job="talos/flux-operator",kind="Kustomization",exported_namespace="flux-system",name="apps",ready="True",suspended="False"}', "values": "1x30"},
    ]


@pytest.mark.skipif(shutil.which("promtool") is None, reason="promtool not installed locally")
def test_talos_core_queries_with_promtool(group, tmp_path):
    rules = {r["uid"]: r["data"][0]["model"]["expr"] for r in group["rules"]}

    # 1. Healthy cluster: zero alerts
    healthy_case = {
        "name": "healthy",
        "interval": "1m",
        "input_series": _base_healthy_series(),
        "promql_expr_test": [
            {"expr": rules["talos-node-not-ready"], "eval_time": "20m", "exp_samples": [{"labels": "{}", "value": 0}]},
            {"expr": rules["talos-deployment-unavailable"], "eval_time": "20m", "exp_samples": []},
            {"expr": rules["talos-statefulset-unavailable"], "eval_time": "20m", "exp_samples": []},
            {"expr": rules["talos-pod-crashloop"], "eval_time": "20m", "exp_samples": []},
            {"expr": rules["talos-flux-not-ready"], "eval_time": "20m", "exp_samples": []},
            {"expr": rules["talos-metrics-absent"], "eval_time": "20m", "exp_samples": [{"labels": "{}", "value": 0}]},
        ],
    }

    # 2. Degraded cluster: every rule fires accurately with expected labels
    degraded = [
        {"series": 'kube_node_status_condition{cluster="talos-home",node="cp-2",condition="Ready",status="true"}', "values": "1x30"},
        {"series": 'kube_node_status_condition{cluster="talos-home",node="cp-3",condition="Ready",status="true"}', "values": "1x30"},
        {"series": 'kube_node_status_condition{cluster="talos-home",node="cp-4",condition="Ready",status="true"}', "values": "0x30"},
        {"series": 'kube_deployment_spec_replicas{cluster="talos-home",namespace="apps",deployment="web"}', "values": "1x30"},
        {"series": 'kube_deployment_status_replicas_available{cluster="talos-home",namespace="apps",deployment="web"}', "values": "0x30"},
        {"series": 'kube_statefulset_replicas{cluster="talos-home",namespace="alloy",statefulset="alloy"}', "values": "1x30"},
        {"series": 'kube_statefulset_status_replicas_ready{cluster="talos-home",namespace="alloy",statefulset="alloy"}', "values": "0x30"},
        {"series": 'kube_pod_container_status_restarts_total{cluster="talos-home",namespace="apps",pod="web-1",container="web"}', "values": "0+1x30"},
        {"series": 'flux_resource_info{cluster="talos-home",job="talos/flux-operator",kind="HelmRelease",exported_namespace="immich",name="immich",ready="False",suspended="False"}', "values": "1x30"},
    ]
    degraded_case = {
        "name": "degraded",
        "interval": "1m",
        "input_series": degraded,
        "promql_expr_test": [
            {"expr": rules["talos-node-not-ready"], "eval_time": "20m", "exp_samples": [{"labels": "{}", "value": 1}]},
            {"expr": rules["talos-deployment-unavailable"], "eval_time": "20m", "exp_samples": [{"labels": '{deployment="web", namespace="apps"}', "value": 1}]},
            {"expr": rules["talos-statefulset-unavailable"], "eval_time": "20m", "exp_samples": [{"labels": '{namespace="alloy", statefulset="alloy"}', "value": 1}]},
            {"expr": rules["talos-pod-crashloop"], "eval_time": "20m", "exp_samples": [{"labels": '{namespace="apps", pod="web-1"}', "value": 1}]},
            {"expr": rules["talos-flux-not-ready"], "eval_time": "20m", "exp_samples": [{"labels": 'flux_resource_info{cluster="talos-home", exported_namespace="immich", job="talos/flux-operator", kind="HelmRelease", name="immich", ready="False", suspended="False"}', "value": 1}]},
            {"expr": rules["talos-metrics-absent"], "eval_time": "20m", "exp_samples": [{"labels": "{}", "value": 1}]},
        ],
    }

    test_file = tmp_path / "talos-core.yml"
    test_file.write_text(yaml.safe_dump({"tests": [healthy_case, degraded_case]}))
    subprocess.run(["promtool", "test", "rules", str(test_file)], check=True)
