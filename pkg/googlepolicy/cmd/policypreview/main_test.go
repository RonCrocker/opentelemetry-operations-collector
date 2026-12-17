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

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	policyv1 "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/gen/go/policy/v1"
	xdsv1 "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/gen/go/xds/v1"
	"github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/preview"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func buildSampleInputs(t *testing.T) ([]byte, []byte, []byte, []byte) {
	t.Helper()

	addPolicy := &policyv1.LogTransformPolicy{
		Id: "add-env",
		Additions: []*policyv1.LogAddition{
			{
				Target: &policyv1.LogTargetSelector{
					Target: &policyv1.LogTargetSelector_LogAttributePath{
						LogAttributePath: &policyv1.AttributePath{Segments: []string{"env"}},
					},
				},
				Source: &policyv1.LogAddition_Value{
					Value: &policyv1.Value{Kind: &policyv1.Value_StringValue{StringValue: "prod"}},
				},
			},
		},
	}
	a, err := anypb.New(addPolicy)
	require.NoError(t, err)

	tc := &xdsv1.TelemetryCollector{Policies: []*anypb.Any{a}}
	tcJSON, err := protojson.Marshal(tc)
	require.NoError(t, err)
	tcProto, err := proto.Marshal(tc)
	require.NoError(t, err)

	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Body().SetStr("hello")
	logsJSON, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
	require.NoError(t, err)
	logsProto, err := (&plog.ProtoMarshaler{}).MarshalLogs(ld)
	require.NoError(t, err)

	return logsJSON, tcJSON, logsProto, tcProto
}

func TestRunCLI(t *testing.T) {
	logsJSON, tcJSON, _, _ := buildSampleInputs(t)
	dir := t.TempDir()

	policiesFile := filepath.Join(dir, "policies.json")
	require.NoError(t, os.WriteFile(policiesFile, tcJSON, 0o600))
	outLogsFile := filepath.Join(dir, "out-logs.json")

	var stdout bytes.Buffer
	err := runCLI(cliConfig{
		logsPath:     "-",
		policiesPath: policiesFile,
		outLogsPath:  outLogsFile,
		outAuditPath: "-",
		pretty:       true,
	}, bytes.NewReader(logsJSON), &stdout)
	require.NoError(t, err)

	var audit preview.AuditTrail
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &audit))
	require.Len(t, audit.Resources, 1)
	assert.Equal(t, "transformed", audit.Resources[0].Scopes[0].Logs[0].Outcome)

	outLogsBytes, err := os.ReadFile(outLogsFile)
	require.NoError(t, err)
	outLogs, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs(outLogsBytes)
	require.NoError(t, err)
	v, ok := outLogs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("env")
	require.True(t, ok)
	assert.Equal(t, "prod", v.Str())
}

func TestHandlePreviewHTTP_JSONAndProtobuf(t *testing.T) {
	logsJSON, tcJSON, logsProto, tcProto := buildSampleInputs(t)

	// JSON request
	reqBody, err := json.Marshal(map[string]json.RawMessage{
		"logs":     logsJSON,
		"policies": tcJSON,
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/preview", bytes.NewReader(reqBody))
	rec := httptest.NewRecorder()
	handlePreviewHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp httpPreviewResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "transformed", resp.Audit.Resources[0].Scopes[0].Logs[0].Outcome)

	// Base64 Protobuf request
	protoReqBody, err := json.Marshal(map[string]string{
		"logs":     base64.StdEncoding.EncodeToString(logsProto),
		"policies": base64.StdEncoding.EncodeToString(tcProto),
	})
	require.NoError(t, err)

	req2 := httptest.NewRequest(http.MethodPost, "/preview", bytes.NewReader(protoReqBody))
	rec2 := httptest.NewRecorder()
	handlePreviewHTTP(rec2, req2)
	require.Equal(t, http.StatusOK, rec2.Code)

	var resp2 httpPreviewResponse
	require.NoError(t, json.Unmarshal(rec2.Body.Bytes(), &resp2))
	var outB64 string
	require.NoError(t, json.Unmarshal(resp2.Logs, &outB64))
	outProto, err := base64.StdEncoding.DecodeString(outB64)
	require.NoError(t, err)
	outLogs, err := (&plog.ProtoUnmarshaler{}).UnmarshalLogs(outProto)
	require.NoError(t, err)
	v, ok := outLogs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("env")
	require.True(t, ok)
	assert.Equal(t, "prod", v.Str())
}

type repeatByteReader byte

func (b repeatByteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

func TestNewHTTPServer_Timeouts(t *testing.T) {
	srv := newHTTPServer("127.0.0.1:8080")
	assert.Equal(t, "127.0.0.1:8080", srv.Addr)
	require.NotNil(t, srv.Handler)
	assert.Equal(t, defaultReadHeaderTimeout, srv.ReadHeaderTimeout)
	assert.Equal(t, defaultReadTimeout, srv.ReadTimeout)
	assert.Equal(t, defaultWriteTimeout, srv.WriteTimeout)
	assert.Equal(t, defaultIdleTimeout, srv.IdleTimeout)
}

func TestHandlePreviewHTTP_BodySizeLimit(t *testing.T) {
	logsJSON, tcJSON, _, _ := buildSampleInputs(t)
	reqBody, err := json.Marshal(map[string]json.RawMessage{
		"logs":     logsJSON,
		"policies": tcJSON,
	})
	require.NoError(t, err)

	// Exact limit succeeds.
	exactHandler := newPreviewHandler(int64(len(reqBody)))
	rec := httptest.NewRecorder()
	exactHandler(rec, httptest.NewRequest(http.MethodPost, "/preview", bytes.NewReader(reqBody)))
	assert.Equal(t, http.StatusOK, rec.Code)

	// One byte over the limit fails with 413 Request Entity Too Large.
	overHandler := newPreviewHandler(int64(len(reqBody)) - 1)
	rec = httptest.NewRecorder()
	overHandler(rec, httptest.NewRequest(http.MethodPost, "/preview", bytes.NewReader(reqBody)))
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	assert.Contains(t, rec.Body.String(), "exceeds limit")

	// Malformed JSON within the limit still returns 400 Bad Request.
	rec = httptest.NewRecorder()
	exactHandler(rec, httptest.NewRequest(http.MethodPost, "/preview", strings.NewReader("{bad")))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestHandlePreviewHTTP_DefaultBodySizeLimit(t *testing.T) {
	srv := newHTTPServer(":0")
	oversized := io.MultiReader(
		strings.NewReader(`{"logs":"`),
		io.LimitReader(repeatByteReader('a'), defaultMaxRequestBodyBytes),
		strings.NewReader(`","policies":{}}`),
	)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/preview", oversized))
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
}
