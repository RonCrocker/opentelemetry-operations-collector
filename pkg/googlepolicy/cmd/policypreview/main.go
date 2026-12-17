// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Command policypreview evaluates telemetry policies against OTLP LogsData and
// outputs the transformed LogsData and 3-level audit trail.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/preview"
)

const (
	defaultMaxRequestBodyBytes int64 = 10 << 20 // 10 MiB
	defaultReadHeaderTimeout         = 5 * time.Second
	defaultReadTimeout               = 15 * time.Second
	defaultWriteTimeout              = 30 * time.Second
	defaultIdleTimeout               = 60 * time.Second
)

type cliConfig struct {
	logsPath     string
	policiesPath string
	outLogsPath  string
	outAuditPath string
	pretty       bool
	listenAddr   string
}

func main() {
	var cfg cliConfig
	flag.StringVar(&cfg.logsPath, "logs", "", "Path to input OTLP LogsData (JSON or Protobuf), or '-' for stdin")
	flag.StringVar(&cfg.policiesPath, "policies", "", "Path to input PolicySet (TelemetryCollector JSON/Protobuf or JSON array)")
	flag.StringVar(&cfg.outLogsPath, "out-logs", os.DevNull, "Path to write output LogsData, or '-' for stdout")
	flag.StringVar(&cfg.outAuditPath, "out-audit", "-", "Path to write audit trail JSON, or '-' for stdout")
	flag.BoolVar(&cfg.pretty, "pretty", true, "Pretty-print audit trail JSON")
	flag.StringVar(&cfg.listenAddr, "listen", "", "If set (e.g. ':8080'), run as an HTTP server instead of CLI mode")
	flag.Parse()

	if cfg.listenAddr != "" {
		srv := newHTTPServer(cfg.listenAddr)
		fmt.Fprintf(os.Stderr, "policypreview listening on %s\n", cfg.listenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "http server error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := runCLI(cfg, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(cfg cliConfig, stdin io.Reader, stdout io.Writer) error {
	if cfg.logsPath == "" {
		return errors.New("--logs is required in CLI mode")
	}
	if cfg.policiesPath == "" {
		return errors.New("--policies is required in CLI mode")
	}
	if cfg.logsPath == "-" && cfg.policiesPath == "-" {
		return errors.New("--logs and --policies cannot both read from stdin ('-')")
	}

	logsBytes, err := readInput(cfg.logsPath, stdin)
	if err != nil {
		return fmt.Errorf("read --logs: %w", err)
	}
	policyBytes, err := readInput(cfg.policiesPath, stdin)
	if err != nil {
		return fmt.Errorf("read --policies: %w", err)
	}

	outLogs, audit, err := preview.PreviewLogs(logsBytes, policyBytes, preview.FormatAuto)
	if err != nil {
		return err
	}

	var auditBytes []byte
	if cfg.pretty {
		auditBytes, err = json.MarshalIndent(audit, "", "  ")
		if err == nil {
			auditBytes = append(auditBytes, '\n')
		}
	} else {
		auditBytes, err = json.Marshal(audit)
		if err == nil {
			auditBytes = append(auditBytes, '\n')
		}
	}
	if err != nil {
		return fmt.Errorf("marshal audit trail: %w", err)
	}

	if err := writeOutput(cfg.outLogsPath, outLogs, stdout); err != nil {
		return fmt.Errorf("write --out-logs: %w", err)
	}
	if err := writeOutput(cfg.outAuditPath, auditBytes, stdout); err != nil {
		return fmt.Errorf("write --out-audit: %w", err)
	}
	return nil
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path)
}

func writeOutput(path string, data []byte, stdout io.Writer) error {
	if path == "" || path == os.DevNull {
		return nil
	}
	if path == "-" {
		_, err := stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

type httpPreviewRequest struct {
	Logs     json.RawMessage `json:"logs"`
	Policies json.RawMessage `json:"policies"`
}

type httpPreviewResponse struct {
	Logs  json.RawMessage     `json:"logs"`
	Audit *preview.AuditTrail `json:"audit"`
}

func newHTTPServer(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/preview", newPreviewHandler(defaultMaxRequestBodyBytes))
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		WriteTimeout:      defaultWriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}
}

func handlePreviewHTTP(w http.ResponseWriter, r *http.Request) {
	newPreviewHandler(defaultMaxRequestBodyBytes)(w, r)
}

func newPreviewHandler(maxBodyBytes int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var req httpPreviewRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				http.Error(w, fmt.Sprintf("request body exceeds limit of %d bytes", maxBodyBytes), http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, fmt.Sprintf("invalid request body: %v", err), http.StatusBadRequest)
			return
		}

		logsBytes, logsIsJSON, err := decodePayload(req.Logs)
		if err != nil {
			http.Error(w, fmt.Sprintf("invalid logs payload: %v", err), http.StatusBadRequest)
			return
		}
		policyBytes, _, err := decodePayload(req.Policies)
		if err != nil {
			http.Error(w, fmt.Sprintf("invalid policies payload: %v", err), http.StatusBadRequest)
			return
		}

		outLogs, audit, err := preview.PreviewLogs(logsBytes, policyBytes, preview.FormatAuto)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		var outLogsJSON json.RawMessage
		if logsIsJSON {
			outLogsJSON = outLogs
		} else {
			encoded, err := json.Marshal(base64.StdEncoding.EncodeToString(outLogs))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			outLogsJSON = encoded
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(httpPreviewResponse{
			Logs:  outLogsJSON,
			Audit: audit,
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}
}

// decodePayload accepts either a raw JSON object/array or a base64-encoded
// string containing binary Protobuf bytes.
func decodePayload(raw json.RawMessage) ([]byte, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false, errors.New("missing payload")
	}
	if trimmed[0] == '"' {
		var b64 string
		if err := json.Unmarshal(trimmed, &b64); err != nil {
			return nil, false, err
		}
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, false, err
		}
		return b, false, nil
	}
	return trimmed, true, nil
}
