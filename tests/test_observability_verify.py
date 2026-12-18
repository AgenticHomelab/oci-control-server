"""Offline contract for Grafana loopback checks under enforce_domain."""
import base64
from pathlib import Path
import re

from jinja2 import Environment, StrictUndefined
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "ansible/roles/observability/tasks/verify.yml"
DROPIN = "/etc/systemd/system/grafana-server.service.d/50-tailnet-url.conf"
DOMAIN = "grafana.example.test"


def _regex_search(value, pattern, *groups):
    """Minimal emulation of Ansible's regex_search filter with group refs."""
    match = re.search(pattern, value)
    if not match:
        return None
    if not groups:
        return match.group(0)
    return [match.group(int(ref.lstrip("\\"))) for ref in groups]


def _env():
    env = Environment(undefined=StrictUndefined)
    env.filters["b64decode"] = lambda value: base64.b64decode(value).decode()
    env.filters["regex_search"] = _regex_search
    env.tests["match"] = lambda value, pattern: re.match(pattern, value) is not None
    env.tests["search"] = lambda value, pattern: re.search(pattern, value) is not None
    return env


def _render(expr, **context):
    return _env().from_string(expr).render(omit="__omit__", **context).strip()


@pytest.fixture(scope="module")
def tasks():
    return {task["name"]: task for task in yaml.safe_load(VERIFY.read_text())}


def _dropin(domain):
    template = (ROOT / "ansible/roles/grafana_tailnet/templates/grafana-url.conf.j2").read_text()
    rendered = Environment(undefined=StrictUndefined).from_string(template).render(grafana_tailnet_hostname=domain)
    return {"content": base64.b64encode(rendered.encode()).decode()}


def _resolve(tasks, exists, content=None, **extra):
    task = tasks["Resolve the Host header Grafana enforces on loopback requests"]
    context = {"grafana_tailnet_url_dropin": {"stat": {"exists": exists}}, **extra}
    if content is not None:
        context["grafana_tailnet_url_dropin_content"] = content
    else:
        # Mirrors Ansible: a skipped slurp registers no content attribute.
        context["grafana_tailnet_url_dropin_content"] = {"skipped": True}
    return _render(task["ansible.builtin.set_fact"]["observability_grafana_enforced_host"], **context)


def test_enforced_domain_is_read_from_the_dropin_without_inventory_vars(tasks):
    slurp = tasks["Read the enforced Grafana tailnet domain drop-in"]
    assert slurp["ansible.builtin.slurp"]["src"] == DROPIN
    assert slurp["when"] == "grafana_tailnet_url_dropin.stat.exists"
    assert _resolve(tasks, True, _dropin(DOMAIN)) == DOMAIN


def test_dropin_domain_wins_over_inventory_fallback(tasks):
    assert _resolve(tasks, True, _dropin(DOMAIN), grafana_tailnet_hostname="other.example.test") == DOMAIN
    empty = {"content": base64.b64encode(b"[Service]\n").decode()}
    assert _resolve(tasks, True, empty, grafana_tailnet_hostname=DOMAIN) == DOMAIN
    assert _resolve(tasks, True, empty) == ""


def test_without_dropin_the_base_localhost_domain_is_used(tasks):
    assert _resolve(tasks, False) == "localhost"
    template = (ROOT / "ansible/roles/observability/templates/grafana.ini.j2").read_text()
    assert "domain = localhost" in template and "enforce_domain = true" in template


def test_unresolved_domain_fails_closed(tasks):
    assertion = tasks["Require a resolvable enforced Grafana domain"]["ansible.builtin.assert"]
    check, = assertion["that"]
    assert _render("{{ " + check + " }}", observability_grafana_enforced_host=DOMAIN) == "True"
    assert _render("{{ " + check + " }}", observability_grafana_enforced_host="") == "False"


@pytest.mark.parametrize("host", [DOMAIN, "localhost"])
def test_unauthenticated_api_rejection_sends_host_and_requires_401(tasks, host):
    uri = tasks["Require unauthenticated Grafana API rejection"]["ansible.builtin.uri"]
    assert uri["url"] == "http://127.0.0.1:3000/api/search"
    assert uri["status_code"] == 401
    assert uri["follow_redirects"] == "none"
    assert _render(uri["headers"]["Host"], observability_grafana_enforced_host=host) == host


@pytest.mark.parametrize("host", [DOMAIN, "localhost"])
def test_readiness_sends_host_only_to_grafana(tasks, host):
    task = tasks["Check loopback readiness endpoints"]
    headers = task["ansible.builtin.uri"]["headers"]
    for item in task["loop"]:
        rendered = _render(headers, item=item, observability_grafana_enforced_host=host)
        expected = str({"Host": host}) if ":3000/" in item else "__omit__"
        assert rendered == expected


def test_host_resolution_precedes_every_grafana_loopback_check():
    names = [task["name"] for task in yaml.safe_load(VERIFY.read_text())]
    resolved = names.index("Require a resolvable enforced Grafana domain")
    assert resolved < names.index("Check loopback readiness endpoints")
    assert resolved < names.index("Require unauthenticated Grafana API rejection")
    assert "grafana_tailnet_hostname}" not in VERIFY.read_text()
