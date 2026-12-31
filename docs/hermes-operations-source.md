# Native Hermes operations source handover

This repository owns the isolated **Ansible** implementation for native Hermes
operations. The operator accepted the live source handover on 2026-11-22
after exact-file comparison, bounded reconciliation and read-back. Native
job identities, schedules, delivery and existing credentials were preserved.

## Source ownership

| Source | Responsibility |
| --- | --- |
| `AgenticHomelab/oci-control-server/ansible/` | Isolated Ansible playbooks, roles, systemd unit templates, pinned host tooling |
| `AgenticHomelab/homelab-secrets/operations/hermes/` | Private fleet prompts and skills, native scheduler job registry, current Omni key renewal helper and private operational runbooks |
| Existing protected operator and host files / OCI Vault | Credentials, recovery identities, full protected input maps and backend selectors |

The Flux and Grafana MCP playbooks additionally require the protected private
`config/oci-control-server.yaml` as controller-side extra vars. It supplies the
existing restricted kubeconfig path, Grafana HTTPS hostname and consumer token
file path; only the token file contains a secret, and that file remains local
and Hermes-owned. Never pass these values through public CI or write them to Git.

These entrypoints are isolated: none is imported by `ansible/playbook.yml`
or by `ansible/roles/hermes/tasks/main.yml`. No new runner, daemon or
scheduler has been introduced.

## Available opt-in playbooks

- `hermes-fleet-health.yml`: installs reviewed native fleet prompts/skills.
  Job identities and schedules remain with Hermes's existing native scheduler.

### Narrow TrueNAS-only selector

For the scoped TrueNAS prompt and shared-skill rollout, use
`hermes-fleet-health.yml` with `--limit control-01 --tags
truenas-readonly-monitor`. This selector includes its source/review checks, the
shared fleet-health skill and the TrueNAS prompt, plus their required
parent-directory tasks. It excludes the shared homelab-operations skill and the
generic loop for other prompts. Talos reference tasks remain outside this tag;
the unfiltered full play continues to own them. Before applying this scoped tag,
verify the installed Talos reference is byte-identical to the source. If it is
absent or differs, stop. Do not widen this rollout to repair reference drift.
The dedicated TrueNAS prompt has one copy task in both the scoped run and the
unfiltered full play. Ansible's default unfiltered execution runs tagged tasks as
usual; the explicit tag narrows execution only when requested. This path copies
source files only: it never creates, updates, or deletes native job records and
never edits native job schedules. Job registration, identity and scheduling
remain owned by Hermes's existing native scheduler.

### Narrow Flux MCP nightly health prompt selector

For an approved source update to the existing `talos-nightly-health` prompt, use
`hermes-fleet-health.yml` with `--limit control-01 --tags
flux-mcp-nightly-prompt`. This selector includes the private-source and apply-review
assertions, the prompt directory, and a task that copies only the existing
`talos-nightly-health.md` prompt. It excludes shared skills and all other
prompts, including the TrueNAS prompt and the generic prompt loop, as well as
Talos reference installation. The selector only installs the
source file; it does not change any native job record or schedule. Update the
registered prompt separately through Hermes's native scheduler, using the exact
installed file and verifying all stable job fields. Use the existing job's
normal scheduled execution for cron-context acceptance; do not create a test job
or change its schedule.

### Narrow read-only fleet collector selector

For deploying the source-controlled read-only Hermes native `--script` pre-run
collectors (`fleet_common.py`, `bazzite-daily-collector.py`,
`truenas-daily-collector.py`, `talos-nightly-collector.py`, and
`talos-report-collector.py`) into `/home/hermes/.hermes/scripts/`, use
`hermes-fleet-health.yml` with `--limit control-01 --tags fleet-collectors`.
This selector includes only the private-source and apply-review assertions, the
`/home/hermes/.hermes/scripts` directory, and those five read-only collector
files; it excludes shared skills, prompts, and native job records. Attach
scripts to existing native jobs separately via `hermes cron edit --script`.

- `hermes-operational-access.yml`: existing scoped native administrator
  configuration and approved operational skills.
- `hermes-omni-key-renewal.yml`: staged native Omni key renewal helper/timer.
  This is not authorization to activate or change any Omni identity.
- `hermes-truenas-opentofu.yml`: approved ARM64 OpenTofu tool and protected
  workspace preparation; no plan/apply or credential discovery.
- `hermes-flux-mcp.yml`: pinned official ARM64 Flux MCP over local stdio,
  using only the existing read-only Kubernetes identity and a curated read-tool
  allowlist. It does not import Flux reconciliation or cluster mutation into
  normal host reconciliation.
- `hermes-grafana-mcp.yml`: pinned official ARM64 Grafana MCP with a
  read-only service-account token file, HTTPS hostname verification, explicit
  query matchers and bounded Prometheus/Loki queries. It does not change Grafana,
  VictoriaMetrics, Loki, listeners, dashboards or alerting.
- `talos-renovate-dispatch.yml`: existing single GitHub Actions dispatch
  service/timer; no new automation owner.

For the first three, explicitly provide `hermes_private_operations_dir`
as an **absolute controller-local** path to a verified
`homelab-secrets/operations/hermes` checkout. The public Ansible role loads
the required private files directly from that path. It does not fetch,
decrypt or synchronize the private repository itself.
The protected OCI input mapping also supplies `hermes_omni_credential_file`
for the existing native Omni credential environment. Neither its exact path
nor its contents is committed to this public source. Private values in the
native job registry, Ansible inventory, existing protected host overlays and
Vault-selected credentials remain subject to their existing ownership.

## GitHub App repository selection

The App helper uses the private organization repository map. Set `GH_REPO`
to an approved repository for every `gh` command through the Hermes wrapper.
Git HTTPS selects the repository from the remote URL. The App identity,
signing key and token permissions remain under their existing custody.

## MCP deployment and rollback

The MCP playbooks are isolated opt-in entrypoints, not part of normal host
reconciliation. They install checksum-pinned official Linux/ARM64 binaries to
versioned root-owned directories and write only the corresponding
`mcp_servers.<name>` entry through `hermes config set`. They do not create a
service, listener, container, scheduler or HTTP bridge, and they never restart
the Hermes gateway. In Ansible check mode, the playbooks validate protected
inputs and report the planned artifact/configuration change. Release download,
extraction, executable checks and the Grafana tool-policy copy are skipped
because they require a real authorized apply. Checksum and exact-version
enforcement occurs during apply before any Hermes MCP entry is written.
Both integrations explicitly disable MCP sampling and elicitation because
server-initiated model calls and human form requests are outside these
read-only integrations' contract.

- Flux MCP uses only the existing restricted kubeconfig path supplied through
  protected host inputs, with explicit `--read-only` mode and secret masking.
  Maintain a per-server `tools.include` allowlist. Do not grant direct Secret,
  RBAC, impersonation, token, or destructive PV/PVC/namespace access for the
  diff tool; the server-side dry-run remains a native/reviewed workflow gap.
  The allowlist excludes generic full-resource and raw pod-log tools: those can
  return unprojected resource specs or log/event text into agent history. Use
  targeted Flux-instance/ownership tracing and metrics; keep bounded, sanitized
  native projections for Events, logs, workload and storage reads. Native
  kubectl/flux and the separate admin identity remain available for repairs.
- Grafana MCP requires the private `grafana_tailnet_hostname` input and an
  existing Hermes-owned mode-0600 service-account token file. Its dedicated
  Grafana service account is created through the native API with the `Viewer`
  role; the playbook only validates the local token-file metadata. Store token
  bytes only in the protected mode-0600 file; never place them in Git,
  config.yaml, Ansible output or MCP arguments. In stdio mode the child loads
  the token once at startup; replacing the file alone does not refresh it.
  Rotate atomically,
  then use Hermes's supported MCP reload/reconnect path and verify tool discovery
  and a Viewer query before retiring the old token. This does not require a
  gateway restart if the active surface supports in-session MCP reload; otherwise
  record a safe continuation checkpoint before any controlled process restart.
  The server-side category and deny configuration, plus Hermes's `tools.include`,
  expose datasource listing and bounded Prometheus queries only; no generic API,
  write, provisioning, rendering or admin tools. Loki tools are deliberately
  withheld because `query_loki_stats` has no enforced maximum time range and log
  tools return raw lines. Keep Loki diagnostics on the existing bounded,
  sanitized native path; datasource listing may still show Loki.
- After either deployment, verify `hermes mcp list`, exact selected tool names,
  TLS/authentication, bounded target reads, effective target-side denials and
  the relevant existing native cron path. Record MCP stderr only after checking
  it for credentials; never enable upstream tool-call logging for production.

For rollback, first disable/remove the affected MCP config entry through the
Hermes CLI and verify the child is disconnected. Then remove only that version's
binary directory through the matching Ansible owner. Keep the Grafana service
account/token until the MCP consumer has been accepted or rolled back; revoke
only its exact token through Grafana's native API after readback. Do not touch
other Grafana credentials, datasources, dashboards or alerting.

## Verification for future changes

1. Record the exact public playbook and private asset revisions. Compare them
   with the installed files and validate protected inputs without logging
   values.
2. Confirm the approved native runner can read both new checkouts and still
   resolve the original protected inventory, host overlays, recovery inputs
   and GitHub App identity. Retain the prior reviewed files for rollback.
3. Validate syntax and controller-side source resolution. Run the existing
   isolated playbooks in check mode with their current reviewed variables.
   Inspect **every predicted change**; no all-roles production play.
4. Under the specific task authorization, select only the matching playbooks,
   inspect the bounded apply and verify pinned artifacts, idempotence, exact
   MCP tool allowlists, live target permissions, TLS and credential custody.
   Preserve existing native Hermes job IDs, schedules, delivery, GitHub
   dispatch and host read-only health.
5. Verify rollback from the retained protected files and current organization
   sources. Keep the exact native job metadata available for in-place prompt
   rollback. Review any scheduler or identity change as a separate operation.

Do not force an Omni renewal, rotate keys, replay nightly maintenance, start
a second Renovate merger or perform an OpenTofu apply to demonstrate source
migration. The private [recovery runbook](https://github.com/AgenticHomelab/homelab-secrets/blob/main/operations/hermes/runbooks/control-host-recovery.md)
describes recovery from the current sources.
