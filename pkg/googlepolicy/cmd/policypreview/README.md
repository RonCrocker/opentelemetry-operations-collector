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

## AuditTrail Structure

- **Level 0 (`resources[]`):** One entry per input `ResourceLogs`, with `pruned` (`bool`) and `scopes[]`.
- **Level 1 (`scopes[]`):** One entry per input `ScopeLogs`, with `pruned` (`bool`) and `logs[]`.
- **Level 2 (`logs[]`):** One entry per input `LogRecord`:
  - `outcome`: `"kept"`, `"dropped"`, or `"transformed"`
  - `output_location`: `{ "resource_index", "scope_index", "log_index" }` in the pruned output `LogsData` (or `null` if dropped)
  - `filter_pass_1` / `filter_pass_2`: `{ "decision": "keep" | "drop" | "pass_through", "matched_policies": [...] }`
  - `transforms`: One object per matched `LogTransformPolicy` (in ascending `policy_id` order), containing `rename`, `add`, `remove`, and `redact` arrays with `{ "target", "applied", "reason" }` for each step
- **Top-level `policy_errors`:** Fail-open compilation/validation errors for any invalid or conflicting policies in the `PolicySet`.
