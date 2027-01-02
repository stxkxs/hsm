# HSM Metrics & Monitoring

The metrics of `hsm-server`, for [Prometheus](https://prometheus.io/). The server shows them at `/metrics` on the port `HSM_METRICS_PORT` (9090 by default).

## Metrics

| Metric | Type | Labels | What it is |
|---|---|---|---|
| `hsm_operations_total` | Counter | `operation`, `algorithm`, `namespace`, `status` | Operations that clients asked for |
| `hsm_operation_errors_total` | Counter | `operation`, `error_type` | Operations that failed |
| `hsm_operation_duration_seconds` | Histogram | `operation`, `algorithm` | How long clients waited for an operation |
| `hsm_keys_total` | Gauge | `namespace`, `type`, `state` | Keys in the HSM |
| `hsm_active_sessions` | Gauge | None | Sessions that are open |

An operation is a request to the REST API, such as `sign` or `generate_key`. Most have the same name in the audit log. Health checks, the files of the web console and unknown addresses are no operations.

The counters begin again when the server starts. Keys and sessions are counted each time somebody asks for the metrics.

### Labels

- `status` is `success` or `failure`. Each failure also counts in `hsm_operation_errors_total`.
- `algorithm` and `type` are the type of key, with its name in the REST API, such as `ED25519`. `algorithm` is empty if the operation failed or needs no key.
- `namespace` is the namespace of the client or of the keys. It is empty if the client is not signed in. If there are more than 10,000, the others count as `_other_`.
- `state` is `pending`, `active`, `deactivated`, `compromised` or `destroyed`.

No metric has the ID of a key or the name of a client. Prometheus can add a label `namespace` of its own, for example in Kubernetes. Then it calls the HSM's label `exported_namespace`.

| `error_type` | HTTP status | Why the operation failed |
|---|---|---|
| `internal` | 500 | An error in the server, for example if it can't write the audit log |
| `timeout` | 408 | It took more than 30 seconds |
| `unavailable` | 503 | The server is stopping |
| `not_implemented` | 501 | The server can't do this, for example encrypt |
| `unauthorized` | 401 | The client is not signed in |
| `forbidden` | 403 | The client or the key may not do this |
| `not_found` | 404 | There is no such key, or it can't be used any more |
| `conflict` | 409 | It already exists |
| `rate_limited` | 429 | There are too many requests |
| `bad_request` | Other 4xx | The request is not valid |
| `cancelled` | None | The client did not wait for the answer. A change can be complete even so |

## Alerts

`prometheus_rules.yml` has alerts on these metrics. Add it to your `prometheus.yml`:

```yaml
rule_files:
  - "prometheus_rules.yml"

scrape_configs:
  - job_name: "hsm"
    static_configs:
      - targets: ["hsm:9090"]
```

| Alert | When it comes |
|---|---|
| `HighErrorRate` | More than 1% of the operations fail because of the server |
| `AuthenticationFailureSpike` | More than 10 requests per second come from clients that are not signed in |
| `HighLatency` | 1% of the operations take more than 1 second |
| `SlowSignOperations` | 5% of the signatures take more than 100 ms |
| `SlowVerifyOperations` | 5% of the verifications take more than 50 ms |
| `LowSuccessRate` | More than 1% of the operations fail, for any reason |
| `NoRecentOperations` | Nobody used the HSM for 10 minutes |

Prometheus itself knows when the server does not answer: `up` is 0. The server does not measure its CPU, memory and disk. Kubernetes has metrics of these for each container and volume.

## Grafana

Import `grafana_dashboard.json`. It shows the operations, the failures, the latency, the keys and the sessions.
