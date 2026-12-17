# policypreview

`policypreview` evaluates OpenTelemetry telemetry policies (`PolicySet` / `xdsv1.TelemetryCollector`) against OTLP `LogsData` and produces:

1. **Transformed `LogsData`** (in the same format as the input: JSON-in → JSON-out, Protobuf-in → Protobuf-out), with dropped records and empty `ScopeLogs`/`ResourceLogs` pruned.
2. **A 3-level `AuditTrail` JSON** mirroring the input `ResourceLogs` → `ScopeLogs` → `LogRecords` hierarchy, recording filter decisions, per-operation transform outcomes, and fail-open policy errors.

It can be used either as a **CLI** or as an **HTTP server**, backed by the [`pkg/googlepolicy/preview`](../../preview/preview.go) Go library.

## CLI Usage

Run from `pkg/googlepolicy`:

```bash
go run ./cmd/policypreview --logs logs.json --policies policies.json
```

### Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--logs` | *(required)* | Path to input OTLP `LogsData` (JSON or Protobuf), or `-` for stdin. |
| `--policies` | *(required)* | Path to input `PolicySet` (`TelemetryCollector` JSON/Protobuf or JSON policy array), or `-` for stdin. |
| `--out-logs` | `/dev/null` | Path to write output `LogsData`, or `-` for stdout. |
| `--out-audit` | `-` | Path to write `AuditTrail` JSON, or `-` for stdout. |
| `--pretty` | `true` | Pretty-print the `AuditTrail` JSON. |
| `--listen` | `""` | If set (e.g. `:8080`), run as an HTTP server instead of CLI mode. |

### Examples

Print the audit trail to stdout and save the transformed logs to a file:

```bash
go run ./cmd/policypreview \
  --logs sample-logs.json \
  --policies sample-policies.json \
  --out-logs transformed-logs.json
```

Read `LogsData` from stdin:

```bash
cat sample-logs.json | go run ./cmd/policypreview --logs - --policies sample-policies.json
```

## Running with Sample Data

Ready-to-run inputs and example outputs live in [`../sample_data`](../sample_data):

- [`sample-logs.json`](../sample_data/sample-logs.json) — 12 OTLP log records across 4 services (`background-worker`, `checkout`, `frontend`, `payments`).
- [`demo1-raw-logs.json`](../sample_data/demo1-raw-logs.json) — 22 OTLP log records starting with `sample-logs.json` plus additional `DEBUG` logs across all 4 services (including separate `prod` and `staging` `background-worker` batches) for diagnosing a production `background-worker` issue.
- [`sample-policies.json`](../sample_data/sample-policies.json) — 3 core policies covering `ACTION_DROP` (on production `DEBUG` logs) with container pruning, `ACTION_KEEP` override, and a 4-stage `LogTransformPolicy` with applied and skipped steps.
- [`sample-policies-advanced.json`](../sample_data/sample-policies-advanced.json) — self-contained superset adding multi-policy `policy_id` ordering, a Filter Pass 2 drop, additional conflict/type-mismatch reasons, and fail-open `policy_errors`.
- [`sample-policies-errors.json`](../sample_data/sample-policies-errors.json) — focused fail-open `policy_errors` example mixing a valid log filter, a valid metric filter (ignored for logs), an unimplemented `TraceTransformPolicy`, an invalid `LogTransformPolicy`, and an unrecognized `@type` URL.
- [`out-logs.json`](../sample_data/out-logs.json) and [`out-audit.json`](../sample_data/out-audit.json) — generated outputs from running `sample-policies.json` against `sample-logs.json`.
- [`generate_sample_logs.py`](../sample_data/generate_sample_logs.py) — helper script to regenerate the sample logs with `telemetrygen`.

Run from `pkg/googlepolicy` to generate `out-logs.json` and `out-audit.json` with the core policies:

```bash
go run ./cmd/policypreview \
  --logs ./cmd/sample_data/sample-logs.json \
  --policies ./cmd/sample_data/sample-policies.json \
  --out-logs ./cmd/sample_data/out-logs.json \
  --out-audit ./cmd/sample_data/out-audit.json
```

To run the advanced/edge-case policy set without overwriting the core outputs:

```bash
go run ./cmd/policypreview \
  --logs ./cmd/sample_data/sample-logs.json \
  --policies ./cmd/sample_data/sample-policies-advanced.json \
  --out-logs ./cmd/sample_data/out-logs-advanced.json \
  --out-audit ./cmd/sample_data/out-audit-advanced.json
```

To see how unsupported, unknown, and invalid policies are reported in `policy_errors` while valid policies still run fail-open:

```bash
go run ./cmd/policypreview \
  --logs ./cmd/sample_data/sample-logs.json \
  --policies ./cmd/sample_data/sample-policies-errors.json \
  --out-logs ./cmd/sample_data/out-logs-errors.json \
  --out-audit ./cmd/sample_data/out-audit-errors.json

# Inspect just the top-level policy_errors array:
jq '.policy_errors' ./cmd/sample_data/out-audit-errors.json
```

In `out-audit-errors.json`:
- `01-valid-drop-debug` still applies, dropping and pruning the `DEBUG` log batches (`background-worker` and `checkout`).
- `02-valid-metric-filter` is a valid implemented policy for another signal, so it is quietly ignored and does **not** appear in `policy_errors`.
- `policy_errors` lists `03-unimplemented-trace-transform` (`"error_type": "policy_type_not_found"`), `04-invalid-empty-regex` (`"error_type": "policy_failed_validation"`, `"class": "transformation"`), and `05-unknown-future-policy` (`"error_type": "policy_type_not_found"`). *(Note: unlike `policypreview`'s fail-open evaluation, a live Collector receiving this revision over xDS would NACK the entire revision whenever `policy_errors` is non-empty.)*

To regenerate the sample and demo logs (requires `telemetrygen`):

```bash
./cmd/sample_data/generate_sample_logs.py --format json --output ./cmd/sample_data/sample-logs.json
# Or as binary Protobuf:
./cmd/sample_data/generate_sample_logs.py --format protobuf --output ./cmd/sample_data/sample-logs.pb
# Generate a specific demo dataset (starts with the base sample logs):
./cmd/sample_data/generate_sample_logs.py --scenario demo1 --format json --output ./cmd/sample_data/demo1-raw-logs.json
# Or generate base and all demo datasets in one run (sharing the captured base logs):
./cmd/sample_data/generate_sample_logs.py --all --format json --output-dir ./cmd/sample_data
```

### Installing `telemetrygen`

If `telemetrygen` is not already installed, install it with Go (from any directory—`@latest` does not modify the repository's `go.mod`):

```bash
go install github.com/open-telemetry/opentelemetry-collector-contrib/cmd/telemetrygen@latest
```

Verify it is on your `PATH` (`generate_sample_logs.py` also checks `GOBIN` and `$(go env GOPATH)/bin` automatically):

```bash
command -v telemetrygen || export PATH="$PATH:$(go env GOPATH)/bin"
telemetrygen logs --help
```

If you needed the `export` line, add it to your shell profile (e.g. `~/.bashrc` or `~/.zshrc`) so it persists across sessions.

## HTTP Mode

Start the server:

```bash
go run ./cmd/policypreview --listen :8080
```

Send a `POST /preview` request with `logs` and `policies` as either raw JSON objects/arrays or base64-encoded Protobuf strings:

```bash
curl -s -X POST http://localhost:8080/preview \
  -H "Content-Type: application/json" \
  -d '{
    "logs": { "resourceLogs": [] },
    "policies": { "policies": [] }
  }' | jq .
```

The response is a JSON object `{ "logs": ..., "audit": ... }` (with `logs` base64-encoded if the input `logs` payload was Protobuf).

The server enforces a 10 MiB request body limit (returning `413` when exceeded) and HTTP timeouts (`ReadHeaderTimeout` 5s, `ReadTimeout` 15s, `WriteTimeout` 30s, `IdleTimeout` 60s). It does not include authentication or TLS; bind to localhost (e.g. `127.0.0.1:8080`) or place it behind an authenticating reverse proxy before exposing it beyond local demos.

## AuditTrail Structure

- **Level 0 (`resources[]`):** One entry per input `ResourceLogs`, with `pruned` (`bool`) and `scopes[]`.
- **Level 1 (`scopes[]`):** One entry per input `ScopeLogs`, with `pruned` (`bool`) and `logs[]`.
- **Level 2 (`logs[]`):** One entry per input `LogRecord`:
  - `outcome`: `"kept"`, `"dropped"`, or `"transformed"`
  - `output_location`: `{ "resource_index", "scope_index", "log_index" }` in the pruned output `LogsData` (or `null` if dropped)
  - `filter_pass_1` / `filter_pass_2`: `{ "decision": "keep" | "drop" | "pass_through", "matched_policies": [...] }`
  - `transforms`: One object per matched `LogTransformPolicy` (in ascending `policy_id` order), containing `rename`, `add`, `remove`, and `redact` arrays with `{ "target", "applied", "reason" }` for each step
- **Top-level `policy_errors`:** Fail-open errors for any unsupported, invalid, or conflicting policies in the `PolicySet`, with `{ "policy_id", "policy_type", "class", "error_type", "error" }` (where `error_type` uses `googlepolicy.ClassifyPolicyError`, e.g. `"policy_type_not_found"` or `"policy_failed_validation"`).
