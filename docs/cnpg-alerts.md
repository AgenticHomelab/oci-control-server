# CNPG alerts in Grafana

The isolated `observability.yml` play provisions a Grafana alert group named
`talos-cnpg` in the Talos folder. Grafana evaluates instant queries every
minute through the existing `control-victoriametrics` Prometheus datasource.
It uses existing notification policies. This role does not create a contact
point or change routing. Verify delivery through the approved operator route.

The [Talos metrics sender](https://github.com/AgenticHomelab/talos-cluster/blob/main/docs/talos-metrics.md)
must be delivering `cluster="talos-home", job="talos/cnpg"` before activation.
Verify each namespace separately. The same rules run for Authentik, Matrix
and Immich. Each has three instances and daily Barman backups.

| Rule suffix | Condition | Pending time | Severity |
| --- | --- | --- | --- |
| archive | Primary last archive failure newer than last success, or a persistent ready WAL queue on any instance | 5m | critical |
| backup | Latest available Barman backup older than 26h, zero or absent | 5m | critical |
| wal | Any instance has WAL bytes at least 50% of declared PVC size | 5m | critical |
| storage | Any instance has database plus WAL bytes at least 80% of declared PVC size | 10m | warning |
| coverage | Fewer than three healthy collectors reporting WAL, queue and database sizes | 10m | warning |

A query returning no data enters Alerting. Evaluation errors use Grafana's
Error state. Check ingestion and scrape coverage before diagnosing an outage.
The [Barman plugin timestamp](https://github.com/cloudnative-pg/plugin-barman-cloud/blob/v0.16.0/web/docs/observability.md)
tracks the latest successful backup regardless of trigger. A manual backup can
mask a missed schedule. Check ScheduledBackup and Backup status separately.

The storage signal is a lower bound. It sums database bytes per instance and
adds that instance's WAL once. It excludes filesystem overhead and other
files. The template assumes 30 GiB for Authentik and Immich and 50 GiB for
Matrix. Review those constants on every PVC resize. No additional kubelet
access is required.

Before any approved rollout, confirm the sender and datasource and review
the existing routing policy. After provisioning and Grafana restart, check
all 15 UIDs, evaluation health and delivery. Keep routing independent from
rule updates. For removal, use Grafana's file provisioning `deleteRules` with
the exact organization and UIDs during an approved change.

CI renders the template and evaluates each expression on synthetic series
with the checksum-pinned promtool in the validation workflow. Run
`python -m pytest -q tests/test_cnpg_alerts.py` with that binary on PATH.
