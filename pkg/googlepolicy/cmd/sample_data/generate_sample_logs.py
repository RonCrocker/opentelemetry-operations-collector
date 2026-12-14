#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Generate a small, varied batch of OTLP LogsData using telemetrygen.

Starts a temporary local OTLP/HTTP listener, runs a handful of telemetrygen
invocations covering different services, severities, and attribute types, stops
the listener, and writes the combined LogsData as either canonical OTLP JSON or
binary Protobuf.

Examples:
  ./generate_sample_logs.py --format json --output sample-logs.json
  ./generate_sample_logs.py --format protobuf --output sample-logs.pb
  ./generate_sample_logs.py --scenario demo1 --format json --output demo1-raw-logs.json
  ./generate_sample_logs.py --all --format json --output-dir .
"""

from __future__ import annotations

import argparse
import gzip
import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from typing import Any

# Each entry becomes one `telemetrygen logs` invocation so the resulting file
# contains a mix of services, severities, and attributes worth demoing.
BASE_BATCHES: list[dict[str, Any]] = [
    {
        "count": 3,
        "severity_text": "DEBUG",
        "severity_number": 5,
        "body": "Polling background job queue",
        "otlp_attributes": ['service.name="background-worker"'],
        "telemetry_attributes": ['env="prod"', 'queue="cleanup"'],
    },
    {
        "count": 2,
        "severity_text": "DEBUG",
        "severity_number": 5,
        "body": "Evaluating cart discount rules",
        "otlp_attributes": ['service.name="checkout"'],
        "telemetry_attributes": ['env="prod"', "cart.items=3"],
    },
    {
        "count": 4,
        "severity_text": "INFO",
        "severity_number": 9,
        "body": "User profile updated",
        "otlp_attributes": ['service.name="frontend"'],
        "telemetry_attributes": [
            'env="staging"',
            'old_key="legacy-value"',
            'user.email="alice@example.com"',
            'debug_hint="remove-me"',
        ],
    },
    {
        "count": 3,
        "severity_text": "ERROR",
        "severity_number": 17,
        "body": "Upstream payment gateway timeout",
        "otlp_attributes": ['service.name="payments"'],
        "telemetry_attributes": [
            'env="prod"',
            "http.response.status_code=504",
            "retryable=true",
        ],
    },
]

# Demo-specific batches appended after BASE_BATCHES so every demo dataset starts
# with the baseline logs from sample-logs.json.
DEMO_ADDITIONS: dict[str, list[dict[str, Any]]] = {
    "demo1": [
        {
            "count": 2,
            "severity_text": "DEBUG",
            "severity_number": 5,
            "body": "Job execution stalled waiting for lock",
            "otlp_attributes": ['service.name="background-worker"'],
            "telemetry_attributes": [
                'env="prod"',
                'queue="billing"',
                "lock.wait_ms=15000",
                'job.id="job-9042"',
            ],
        },
        {
            "count": 2,
            "severity_text": "DEBUG",
            "severity_number": 5,
            "body": "Job lock acquired and completed",
            "otlp_attributes": ['service.name="background-worker"'],
            "telemetry_attributes": [
                'env="staging"',
                'queue="billing"',
                "lock.wait_ms=12",
            ],
        },
        {
            "count": 2,
            "severity_text": "DEBUG",
            "severity_number": 5,
            "body": "Applying promo code calculation",
            "otlp_attributes": ['service.name="checkout"'],
            "telemetry_attributes": [
                'env="staging"',
                "cart.items=1",
                "promo.applied=false",
            ],
        },
        {
            "count": 2,
            "severity_text": "DEBUG",
            "severity_number": 5,
            "body": "Session token refreshed for secret-42",
            "otlp_attributes": ['service.name="frontend"'],
            "telemetry_attributes": [
                'env="prod"',
                "cache.hit=false",
                'user.email="bob@example.com"',
            ],
        },
        {
            "count": 2,
            "severity_text": "DEBUG",
            "severity_number": 5,
            "body": "Retrying upstream payment gateway request",
            "otlp_attributes": ['service.name="payments"'],
            "telemetry_attributes": [
                'env="prod"',
                "retry.attempt=2",
                "retryable=true",
            ],
        },
    ],
}

# Uses the repo's existing plog module to produce canonical OTLP JSON without
# requiring any third-party Python protobuf packages.
_PROTO_TO_JSON_GO = """\
package main

import (
\t"fmt"
\t"io"
\t"os"

\t"go.opentelemetry.io/collector/pdata/plog"
)

func main() {
\traw, err := io.ReadAll(os.Stdin)
\tif err != nil {
\t\tfmt.Fprintf(os.Stderr, "read stdin: %v\\n", err)
\t\tos.Exit(1)
\t}
\tld, err := (&plog.ProtoUnmarshaler{}).UnmarshalLogs(raw)
\tif err != nil {
\t\tfmt.Fprintf(os.Stderr, "unmarshal protobuf logs: %v\\n", err)
\t\tos.Exit(1)
\t}
\tout, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
\tif err != nil {
\t\tfmt.Fprintf(os.Stderr, "marshal json logs: %v\\n", err)
\t\tos.Exit(1)
\t}
\tif _, err := os.Stdout.Write(out); err != nil {
\t\tfmt.Fprintf(os.Stderr, "write stdout: %v\\n", err)
\t\tos.Exit(1)
\t}
}
"""


class _CaptureServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), _OTLPLogHandler)
        self.lock = threading.Lock()
        self.payload = bytearray()
        self.request_count = 0
        self.errors: list[str] = []

    def record_error(self, msg: str) -> None:
        with self.lock:
            self.errors.append(msg)

    def append_payload(self, data: bytes) -> None:
        # ExportLogsServiceRequest and LogsData both have only a single field
        # (repeated ResourceLogs resource_logs = 1), so concatenating raw
        # uncompressed Protobuf bodies merges them into one valid LogsData.
        with self.lock:
            self.payload.extend(data)
            self.request_count += 1


def _read_chunked(rfile: Any) -> bytes:
    chunks = bytearray()
    while True:
        line = rfile.readline()
        if not line:
            raise ValueError("unexpected EOF reading chunk size")
        size = int(line.split(b";", 1)[0].strip(), 16)
        if size == 0:
            while rfile.readline() not in (b"\r\n", b"\n", b""):
                pass
            break
        chunk = rfile.read(size)
        if len(chunk) != size:
            raise ValueError("unexpected EOF reading chunk body")
        chunks.extend(chunk)
        if rfile.read(2) != b"\r\n":
            raise ValueError("missing CRLF after chunk body")
    return bytes(chunks)


class _OTLPLogHandler(http.server.BaseHTTPRequestHandler):
    server: _CaptureServer

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/v1/logs":
            self.server.record_error(f"unexpected POST path: {path}")
            self.send_response(404)
            self.end_headers()
            return

        try:
            transfer_enc = self.headers.get("Transfer-Encoding", "").lower()
            if "chunked" in transfer_enc:
                body = _read_chunked(self.rfile)
            else:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0:
                    raise ValueError("negative Content-Length")
                body = self.rfile.read(length)
        except ValueError as exc:
            self.server.record_error(f"failed to read request body: {exc}")
            self.send_response(400)
            self.end_headers()
            return

        content_enc = self.headers.get("Content-Encoding", "").strip().lower()
        if content_enc == "gzip":
            try:
                body = gzip.decompress(body)
            except OSError as exc:
                self.server.record_error(f"failed to decompress gzip body: {exc}")
                self.send_response(400)
                self.end_headers()
                return
        elif content_enc not in ("", "identity"):
            self.server.record_error(f"unsupported Content-Encoding: {content_enc}")
            self.send_response(415)
            self.end_headers()
            return

        content_type = (
            self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        )
        if content_type not in ("", "application/x-protobuf"):
            self.server.record_error(f"unsupported Content-Type: {content_type}")
            self.send_response(415)
            self.end_headers()
            return

        self.server.append_payload(body)
        self.send_response(200)
        self.send_header("Content-Type", "application/x-protobuf")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def _go_env(var: str) -> str:
    if not shutil.which("go"):
        return ""
    proc = subprocess.run(
        ["go", "env", var], capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def find_telemetrygen(explicit_path: str | None) -> str:
    if explicit_path:
        path = Path(explicit_path)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        raise RuntimeError(f"telemetrygen binary not executable: {explicit_path}")

    found = shutil.which("telemetrygen")
    if found:
        return found

    candidates: list[Path] = []
    gobin = _go_env("GOBIN")
    if gobin:
        candidates.append(Path(gobin) / "telemetrygen")
    gopath = _go_env("GOPATH")
    if gopath:
        for entry in gopath.split(os.pathsep):
            if entry:
                candidates.append(Path(entry) / "bin" / "telemetrygen")

    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    raise RuntimeError(
        "telemetrygen not found on PATH or in Go bin directory. Install with:\n"
        "  go install github.com/open-telemetry/opentelemetry-collector-contrib/cmd/telemetrygen@latest"
    )


def find_go_module_dir() -> Path:
    def has_pdata(mod_dir: Path) -> bool:
        go_mod = mod_dir / "go.mod"
        return go_mod.is_file() and (
            "go.opentelemetry.io/collector/pdata" in go_mod.read_text(encoding="utf-8")
        )

    # Default location: pkg/googlepolicy (three parents above generate_sample_logs.py).
    script_parents = Path(__file__).resolve().parents
    if len(script_parents) > 2 and has_pdata(script_parents[2]):
        return script_parents[2]

    for base in (Path.cwd(), *Path.cwd().parents):
        for candidate in (base / "pkg" / "googlepolicy", base):
            if has_pdata(candidate):
                return candidate

    raise RuntimeError(
        "could not locate a Go module containing go.opentelemetry.io/collector/pdata; "
        "run this script from inside the repository to use --format json"
    )


def proto_to_json(proto_bytes: bytes, compact: bool) -> tuple[bytes, int, int]:
    if not shutil.which("go"):
        raise RuntimeError("`go` is required on PATH to convert Protobuf logs to JSON")

    module_dir = find_go_module_dir()
    with tempfile.TemporaryDirectory(prefix="policypreview-json-") as tmpdir:
        go_file = Path(tmpdir) / "convert.go"
        go_file.write_text(_PROTO_TO_JSON_GO, encoding="utf-8")
        proc = subprocess.run(
            ["go", "run", str(go_file)],
            cwd=module_dir,
            input=proto_bytes,
            capture_output=True,
            check=False,
        )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"failed to convert Protobuf logs to JSON:\n{err}")

    doc = json.loads(proc.stdout.decode("utf-8"))
    resource_logs = doc.get("resourceLogs", [])
    log_count = sum(
        len(sl.get("logRecords", []))
        for rl in resource_logs
        for sl in rl.get("scopeLogs", [])
    )
    if compact:
        out = proc.stdout.rstrip(b"\n") + b"\n"
    else:
        out = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    return out, len(resource_logs), log_count


def capture_logs(
    telemetrygen_bin: str, port: int, batches: list[dict[str, Any]]
) -> tuple[bytes, int]:
    server = _CaptureServer(port)
    actual_port = server.server_address[1]
    endpoint = f"127.0.0.1:{actual_port}"

    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
    )
    thread.start()

    try:
        for batch in batches:
            cmd = [
                telemetrygen_bin,
                "logs",
                "--otlp-http",
                "--otlp-insecure",
                "--otlp-endpoint",
                endpoint,
                "--logs",
                str(batch["count"]),
                "--severity-text",
                batch["severity_text"],
                "--severity-number",
                str(batch["severity_number"]),
                "--body",
                batch["body"],
            ]
            for attr in batch["otlp_attributes"]:
                cmd.extend(["--otlp-attributes", attr])
            for attr in batch["telemetry_attributes"]:
                cmd.extend(["--telemetry-attributes", attr])

            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                details = "\n".join(
                    part for part in (proc.stdout.strip(), proc.stderr.strip()) if part
                )
                raise RuntimeError(
                    f"telemetrygen failed (exit {proc.returncode}):\n{details}"
                )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    if server.errors:
        raise RuntimeError(
            "listener encountered errors:\n  - " + "\n  - ".join(server.errors)
        )
    if not server.payload:
        raise RuntimeError("no log data was received from telemetrygen")

    return bytes(server.payload), server.request_count


def default_output_name(scenario: str, fmt: str) -> str:
    ext = ".json" if fmt == "json" else ".pb"
    stem = "sample-logs" if scenario == "base" else f"{scenario}-raw-logs"
    return f"{stem}{ext}"


def scenario_batches(scenario: str) -> list[dict[str, Any]]:
    if scenario == "base":
        return list(BASE_BATCHES)
    return [*BASE_BATCHES, *DEMO_ADDITIONS[scenario]]


def resolve_format_and_output(
    fmt: str | None, output: str | None, scenario: str = "base"
) -> tuple[str, str]:
    if fmt is None:
        if output and output != "-" and Path(output).suffix.lower() in (".pb", ".binpb"):
            fmt = "protobuf"
        else:
            fmt = "json"
    if output is None:
        output = default_output_name(scenario, fmt)
    return fmt, output


def write_output(
    proto_bytes: bytes, req_count: int, fmt: str, output: str, compact: bool
) -> None:
    if fmt == "json":
        out_bytes, res_count, log_count = proto_to_json(proto_bytes, compact)
        summary = (
            f"{log_count} log records ({res_count} resources, "
            f"{req_count} HTTP requests, {len(out_bytes)} bytes)"
        )
    else:
        out_bytes = proto_bytes
        summary = f"{len(out_bytes)} bytes ({req_count} HTTP requests)"

    if output == "-":
        sys.stdout.buffer.write(out_bytes)
        dest = "stdout"
    else:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(out_bytes)
        dest = str(out_path)

    print(f"Wrote {summary} as {fmt} to {dest}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Capture a small, varied batch of OTLP LogsData from telemetrygen."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--scenario",
        choices=("base", *DEMO_ADDITIONS.keys()),
        default=None,
        help="Dataset scenario to generate (default: base).",
    )
    mode_group.add_argument(
        "--all",
        action="store_true",
        help="Generate base and all demo datasets in one run, reusing the captured base logs.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("json", "protobuf"),
        default=None,
        help="Output format (inferred from --output extension if omitted; defaults to json).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help=(
            "Output file path, or '-' for stdout "
            "(defaults to sample-logs.{json,pb} for base or <scenario>-raw-logs.{json,pb} for demos)."
        ),
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Directory for generated files when --all is set (default: current directory).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Local port for the temporary HTTP listener (default: 0 for an ephemeral free port).",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Write compact single-line JSON instead of pretty-printed JSON.",
    )
    parser.add_argument(
        "--telemetrygen",
        default=None,
        help="Path to the telemetrygen binary (auto-detected if omitted).",
    )
    args = parser.parse_args(argv)

    if args.all and args.output is not None:
        parser.error("--output cannot be used with --all; use --output-dir instead")
    if not args.all and args.output_dir is not None:
        parser.error("--output-dir can only be used with --all")

    try:
        telemetrygen_bin = find_telemetrygen(args.telemetrygen)
        if args.all:
            fmt = args.format or "json"
            out_dir = Path(args.output_dir or ".")
            base_proto, base_reqs = capture_logs(telemetrygen_bin, args.port, BASE_BATCHES)
            write_output(
                base_proto,
                base_reqs,
                fmt,
                str(out_dir / default_output_name("base", fmt)),
                args.compact,
            )
            for demo_name, extra_batches in DEMO_ADDITIONS.items():
                extra_proto, extra_reqs = capture_logs(
                    telemetrygen_bin, args.port, extra_batches
                )
                write_output(
                    base_proto + extra_proto,
                    base_reqs + extra_reqs,
                    fmt,
                    str(out_dir / default_output_name(demo_name, fmt)),
                    args.compact,
                )
        else:
            scenario = args.scenario or "base"
            fmt, output = resolve_format_and_output(args.format, args.output, scenario)
            proto_bytes, req_count = capture_logs(
                telemetrygen_bin, args.port, scenario_batches(scenario)
            )
            write_output(proto_bytes, req_count, fmt, output, args.compact)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
