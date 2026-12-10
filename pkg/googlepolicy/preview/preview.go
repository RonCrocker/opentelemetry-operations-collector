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

// Package preview evaluates telemetry policies against OTLP LogsData and
// returns both the transformed LogsData and a 3-level nested audit trail
// describing how each policy applied to every input log record.
package preview

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/gen/go/policy/v1"
	xdsv1 "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/gen/go/xds/v1"
	"github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/filelogsource"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/hostmetricssource"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/iissource"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/journaldsource"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/logfilter"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/logtransform"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/metricfilter"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/tracefilter"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/tracesampling"
	_ "github.com/GoogleCloudPlatform/opentelemetry-operations-collector/pkg/googlepolicy/windowseventlogsource"
	"go.opentelemetry.io/collector/pdata/plog"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/anypb"
)

// Format specifies the wire encoding of LogsData and PolicySet inputs/outputs.
type Format int

const (
	// FormatAuto detects JSON (leading '{' or '[') vs binary Protobuf.
	FormatAuto Format = iota
	// FormatJSON encodes and decodes using canonical Protobuf JSON.
	FormatJSON
	// FormatProtobuf encodes and decodes using binary Protobuf.
	FormatProtobuf
)

// AuditTrail is the top-level preview metadata mirroring the 3-level
// Resource -> Scope -> Log hierarchy of the source LogsData.
type AuditTrail struct {
	Resources    []*ResourcePreview `json:"resources"`
	PolicyErrors []PolicyError      `json:"policy_errors,omitempty"`
}

// PolicyError records a fail-open compilation, validation, or unsupported-type
// error for a policy in the PolicySet.
type PolicyError struct {
	PolicyID   string `json:"policy_id"`
	PolicyType string `json:"policy_type,omitempty"`
	Class      string `json:"class,omitempty"`
	ErrorType  string `json:"error_type,omitempty"`
	Error      string `json:"error"`
}

// ResourcePreview is Level 0 of the audit trail (one entry per input ResourceLogs).
type ResourcePreview struct {
	Pruned bool            `json:"pruned"`
	Scopes []*ScopePreview `json:"scopes"`
}

// ScopePreview is Level 1 of the audit trail (one entry per input ScopeLogs).
type ScopePreview struct {
	Pruned bool          `json:"pruned"`
	Logs   []*LogPreview `json:"logs"`
}

// LogPreview is Level 2 of the audit trail (one entry per input LogRecord).
type LogPreview struct {
	Outcome        string                   `json:"outcome"`
	OutputLocation *OutputLocation          `json:"output_location"`
	FilterPass1    *FilterResult            `json:"filter_pass_1,omitempty"`
	Transforms     []*TransformPolicyResult `json:"transforms,omitempty"`
	FilterPass2    *FilterResult            `json:"filter_pass_2,omitempty"`
}

// OutputLocation identifies where a surviving log record landed in the output
// LogsData after dropped records and empty containers were pruned.
type OutputLocation struct {
	ResourceIndex int `json:"resource_index"`
	ScopeIndex    int `json:"scope_index"`
	LogIndex      int `json:"log_index"`
}

// FilterResult records the outcome of evaluating all LogFilterPolicy rules in
// a filter pass.
type FilterResult struct {
	Decision        string                `json:"decision"`
	MatchedPolicies []MatchedFilterPolicy `json:"matched_policies"`
}

// MatchedFilterPolicy identifies a LogFilterPolicy that matched the log record.
type MatchedFilterPolicy struct {
	PolicyID string `json:"policy_id"`
	Action   string `json:"action"`
}

// TransformPolicyResult records the per-stage, per-step outcomes for a single
// matching LogTransformPolicy.
type TransformPolicyResult struct {
	PolicyID string                             `json:"policy_id"`
	Rename   []googlepolicy.TransformStepResult `json:"rename"`
	Add      []googlepolicy.TransformStepResult `json:"add"`
	Remove   []googlepolicy.TransformStepResult `json:"remove"`
	Redact   []googlepolicy.TransformStepResult `json:"redact"`
}

// PreviewLogs decodes logsBytes (OTLP LogsData) and policySetBytes
// (xdsv1.TelemetryCollector or a JSON policy list), evaluates the policies
// against the logs, and returns the resulting LogsData encoded in the same
// format as logsBytes along with the 3-level AuditTrail.
func PreviewLogs(logsBytes, policySetBytes []byte, format Format) ([]byte, *AuditTrail, error) {
	logsFmt := resolveFormat(logsBytes, format)
	ld, err := unmarshalLogs(logsBytes, logsFmt)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshal logs: %w", err)
	}

	psFmt := resolveFormat(policySetBytes, format)
	ps, err := unmarshalPolicySet(policySetBytes, psFmt)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshal policy set: %w", err)
	}

	outLogs, audit, err := PreviewLogsData(ld, ps)
	if err != nil {
		return nil, nil, err
	}

	outBytes, err := marshalLogs(outLogs, logsFmt)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal output logs: %w", err)
	}
	return outBytes, audit, nil
}

// PreviewLogsData evaluates ps against a clone of ld, returning the pruned
// output plog.Logs and the 3-level AuditTrail without mutating ld.
func PreviewLogsData(ld plog.Logs, ps *googlepolicy.PolicySet) (plog.Logs, *AuditTrail, error) {
	out := plog.NewLogs()
	ld.CopyTo(out)

	audit := &AuditTrail{
		Resources: make([]*ResourcePreview, 0, out.ResourceLogs().Len()),
	}

	var (
		filterPolicies    []googlepolicy.LogFilterPolicyEvaluator
		transformPolicies []googlepolicy.LogTransformPolicyEvaluator
	)
	if ps != nil {
		for _, fp := range ps.FailedPolicies {
			var errStr, errType string
			if fp.Err != nil {
				errStr = fp.Err.Error()
				errType = googlepolicy.ClassifyPolicyError(fp.Err)
			}
			audit.PolicyErrors = append(audit.PolicyErrors, PolicyError{
				PolicyID:   fp.ID,
				PolicyType: fp.Type,
				Class:      string(fp.Class),
				ErrorType:  errType,
				Error:      errStr,
			})
		}
		for _, tp := range ps.TransformationPolicies() {
			if tp == nil {
				continue
			}
			switch p := tp.(type) {
			case googlepolicy.LogFilterPolicyEvaluator:
				filterPolicies = append(filterPolicies, p)
			case googlepolicy.LogTransformPolicyEvaluator:
				if err := p.Validate(); err != nil {
					audit.PolicyErrors = append(audit.PolicyErrors, PolicyError{
						PolicyID:   p.PolicyName(),
						PolicyType: p.PolicyType(),
						Class:      string(p.PolicyClass()),
						ErrorType:  googlepolicy.ClassifyPolicyError(fmt.Errorf("%w: %w", googlepolicy.ErrPolicyFailedValidation, err)),
						Error:      err.Error(),
					})
					continue
				}
				transformPolicies = append(transformPolicies, p)
			}
		}
	}

	slices.SortFunc(filterPolicies, func(a, b googlepolicy.LogFilterPolicyEvaluator) int {
		return cmp.Compare(a.PolicyName(), b.PolicyName())
	})
	slices.SortFunc(transformPolicies, func(a, b googlepolicy.LogTransformPolicyEvaluator) int {
		return cmp.Compare(a.PolicyName(), b.PolicyName())
	})

	outResIdx := 0
	out.ResourceLogs().RemoveIf(func(rl plog.ResourceLogs) bool {
		resource := rl.Resource()
		resourceSchemaURL := rl.SchemaUrl()
		resPreview := &ResourcePreview{
			Scopes: make([]*ScopePreview, 0, rl.ScopeLogs().Len()),
		}
		audit.Resources = append(audit.Resources, resPreview)

		outScopeIdx := 0
		rl.ScopeLogs().RemoveIf(func(sl plog.ScopeLogs) bool {
			scope := sl.Scope()
			scopeSchemaURL := sl.SchemaUrl()
			scopePreview := &ScopePreview{
				Logs: make([]*LogPreview, 0, sl.LogRecords().Len()),
			}
			resPreview.Scopes = append(resPreview.Scopes, scopePreview)

			outLogIdx := 0
			sl.LogRecords().RemoveIf(func(lr plog.LogRecord) bool {
				ctx := googlepolicy.LogContext{
					Record:            lr,
					Resource:          resource,
					Scope:             scope,
					ResourceSchemaURL: resourceSchemaURL,
					ScopeSchemaURL:    scopeSchemaURL,
				}
				lp, dropped := evalLogWithAudit(ctx, filterPolicies, transformPolicies)
				if !dropped {
					lp.OutputLocation = &OutputLocation{
						ResourceIndex: outResIdx,
						ScopeIndex:    outScopeIdx,
						LogIndex:      outLogIdx,
					}
					outLogIdx++
				}
				scopePreview.Logs = append(scopePreview.Logs, lp)
				return dropped
			})

			pruned := sl.LogRecords().Len() == 0
			scopePreview.Pruned = pruned
			if !pruned {
				outScopeIdx++
			}
			return pruned
		})

		pruned := rl.ScopeLogs().Len() == 0
		resPreview.Pruned = pruned
		if !pruned {
			outResIdx++
		}
		return pruned
	})

	return out, audit, nil
}

func evalLogWithAudit(
	ctx googlepolicy.LogContext,
	filterPolicies []googlepolicy.LogFilterPolicyEvaluator,
	transformPolicies []googlepolicy.LogTransformPolicyEvaluator,
) (*LogPreview, bool) {
	lp := &LogPreview{}

	if len(filterPolicies) > 0 {
		res1, dropped1 := evalFiltersWithAudit(ctx, filterPolicies)
		lp.FilterPass1 = res1
		if dropped1 {
			lp.Outcome = "dropped"
			return lp, true
		}
	}

	var matched []*transformEntry
	for _, tp := range transformPolicies {
		if tp.MatchesLog(ctx) {
			matched = append(matched, &transformEntry{
				eval: tp,
				result: &TransformPolicyResult{
					PolicyID: tp.PolicyName(),
					Rename:   []googlepolicy.TransformStepResult{},
					Add:      []googlepolicy.TransformStepResult{},
					Remove:   []googlepolicy.TransformStepResult{},
					Redact:   []googlepolicy.TransformStepResult{},
				},
			})
		}
	}

	var modified bool
	if len(matched) > 0 {
		for _, stage := range [...]googlepolicy.TransformStage{
			googlepolicy.TransformStageRename,
			googlepolicy.TransformStageAdd,
			googlepolicy.TransformStageRemove,
			googlepolicy.TransformStageRedact,
		} {
			for _, entry := range matched {
				var stageModified bool
				if obs, ok := entry.eval.(googlepolicy.ObservedLogTransformPolicyEvaluator); ok {
					res := obs.TransformLogStageObserved(stage, ctx, func(step googlepolicy.TransformStepResult) {
						appendStageStep(entry.result, stage, step)
					})
					stageModified = res == googlepolicy.TransformModified
				} else {
					stageModified = entry.eval.TransformLogStage(stage, ctx) == googlepolicy.TransformModified
				}
				if stageModified {
					modified = true
				}
			}
		}
		lp.Transforms = make([]*TransformPolicyResult, len(matched))
		for i, entry := range matched {
			lp.Transforms[i] = entry.result
		}
	}

	if modified && len(filterPolicies) > 0 {
		res2, dropped2 := evalFiltersWithAudit(ctx, filterPolicies)
		lp.FilterPass2 = res2
		if dropped2 {
			lp.Outcome = "dropped"
			return lp, true
		}
	}

	if modified {
		lp.Outcome = "transformed"
	} else {
		lp.Outcome = "kept"
	}
	return lp, false
}

type transformEntry struct {
	eval   googlepolicy.LogTransformPolicyEvaluator
	result *TransformPolicyResult
}

func appendStageStep(res *TransformPolicyResult, stage googlepolicy.TransformStage, step googlepolicy.TransformStepResult) {
	switch stage {
	case googlepolicy.TransformStageRename:
		res.Rename = append(res.Rename, step)
	case googlepolicy.TransformStageAdd:
		res.Add = append(res.Add, step)
	case googlepolicy.TransformStageRemove:
		res.Remove = append(res.Remove, step)
	case googlepolicy.TransformStageRedact:
		res.Redact = append(res.Redact, step)
	}
}

func evalFiltersWithAudit(ctx googlepolicy.LogContext, policies []googlepolicy.LogFilterPolicyEvaluator) (*FilterResult, bool) {
	res := &FilterResult{
		Decision:        "pass_through",
		MatchedPolicies: []MatchedFilterPolicy{},
	}
	var hasKeep, hasDrop bool
	for _, p := range policies {
		switch p.FilterLog(ctx) {
		case googlepolicy.FilterKeep:
			hasKeep = true
			res.MatchedPolicies = append(res.MatchedPolicies, MatchedFilterPolicy{
				PolicyID: p.PolicyName(),
				Action:   "ACTION_KEEP",
			})
		case googlepolicy.FilterDrop:
			hasDrop = true
			res.MatchedPolicies = append(res.MatchedPolicies, MatchedFilterPolicy{
				PolicyID: p.PolicyName(),
				Action:   "ACTION_DROP",
			})
		}
	}
	if hasKeep {
		res.Decision = "keep"
		return res, false
	}
	if hasDrop {
		res.Decision = "drop"
		return res, true
	}
	return res, false
}

func resolveFormat(data []byte, format Format) Format {
	if format != FormatAuto {
		return format
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		return FormatJSON
	}
	return FormatProtobuf
}

func unmarshalLogs(data []byte, format Format) (plog.Logs, error) {
	switch format {
	case FormatJSON:
		return (&plog.JSONUnmarshaler{}).UnmarshalLogs(data)
	case FormatProtobuf:
		return (&plog.ProtoUnmarshaler{}).UnmarshalLogs(data)
	default:
		return plog.Logs{}, fmt.Errorf("unsupported logs format: %d", format)
	}
}

func marshalLogs(ld plog.Logs, format Format) ([]byte, error) {
	switch format {
	case FormatJSON:
		return (&plog.JSONMarshaler{}).MarshalLogs(ld)
	case FormatProtobuf:
		return (&plog.ProtoMarshaler{}).MarshalLogs(ld)
	default:
		return nil, fmt.Errorf("unsupported logs format: %d", format)
	}
}

func unmarshalPolicySet(data []byte, format Format) (*googlepolicy.PolicySet, error) {
	if format == FormatJSON {
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) > 0 && trimmed[0] == '[' {
			var rawPolicies []map[string]any
			if err := json.Unmarshal(trimmed, &rawPolicies); err != nil {
				return nil, fmt.Errorf("unmarshal json policy array: %w", err)
			}
			ps, err := googlepolicy.MakePolicySet("", rawPolicies)
			if ps != nil {
				return ps, nil
			}
			return nil, err
		}
	}

	var (
		tc     *xdsv1.TelemetryCollector
		failed []googlepolicy.FailedPolicy
		err    error
	)
	switch format {
	case FormatJSON:
		tc, failed, err = unmarshalTelemetryCollectorJSON(data)
		if err != nil {
			return nil, err
		}
	case FormatProtobuf:
		var parsed xdsv1.TelemetryCollector
		if err := proto.Unmarshal(data, &parsed); err != nil {
			return nil, fmt.Errorf("unmarshal TelemetryCollector protobuf: %w", err)
		}
		tc = &parsed
	default:
		return nil, fmt.Errorf("unsupported policy set format: %d", format)
	}

	msgs := make([]proto.Message, 0, len(tc.GetPolicies()))
	for i, anyMsg := range tc.GetPolicies() {
		if anyMsg == nil {
			continue
		}
		m, err := anypb.UnmarshalNew(anyMsg, proto.UnmarshalOptions{})
		if err != nil {
			if errors.Is(err, protoregistry.NotFound) {
				typeURL := anyMsg.GetTypeUrl()
				failed = append(failed, googlepolicy.FailedPolicy{
					ID:   fmt.Sprintf("index_%d", i),
					Type: typeNameFromURL(typeURL),
					Err:  fmt.Errorf("policy at index %d: %w: unknown proto type %q", i, googlepolicy.ErrPolicyTypeNotFound, typeURL),
				})
				continue
			}
			return nil, fmt.Errorf("unpack policies[%d] (%s): %w", i, anyMsg.GetTypeUrl(), err)
		}
		msgs = append(msgs, m)
	}
	ps, err := googlepolicy.MakePolicySetFromProtos("", tc.GetPolicySetRevision(), msgs)
	if ps != nil {
		ps.FailedPolicies = append(ps.FailedPolicies, failed...)
		return ps, nil
	}
	return nil, err
}

func unmarshalTelemetryCollectorJSON(data []byte) (*xdsv1.TelemetryCollector, []googlepolicy.FailedPolicy, error) {
	var tc xdsv1.TelemetryCollector
	origErr := protojson.Unmarshal(data, &tc)
	if origErr == nil {
		return &tc, nil, nil
	}

	// protojson.Unmarshal aborts on the first google.protobuf.Any with an
	// unknown @type. Decode the envelope and each entry of "policies"
	// separately so unknown @type entries fail open into FailedPolicies while
	// malformed JSON or schema errors on known types still fail.
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(data, &envelope); err != nil {
		return nil, nil, fmt.Errorf("unmarshal TelemetryCollector json: %w", origErr)
	}
	rawPolicies, hasPolicies := envelope["policies"]
	if !hasPolicies {
		return nil, nil, fmt.Errorf("unmarshal TelemetryCollector json: %w", origErr)
	}
	delete(envelope, "policies")
	restBytes, err := json.Marshal(envelope)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshal TelemetryCollector json: %w", origErr)
	}
	tc = xdsv1.TelemetryCollector{}
	if err := protojson.Unmarshal(restBytes, &tc); err != nil {
		return nil, nil, fmt.Errorf("unmarshal TelemetryCollector json: %w", origErr)
	}

	var items []json.RawMessage
	if err := json.Unmarshal(rawPolicies, &items); err != nil {
		return nil, nil, fmt.Errorf("unmarshal TelemetryCollector json: %w", origErr)
	}

	var failed []googlepolicy.FailedPolicy
	for i, item := range items {
		trimmed := bytes.TrimSpace(item)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return nil, nil, fmt.Errorf("unmarshal TelemetryCollector json: %w", origErr)
		}
		var anyMsg anypb.Any
		if err := protojson.Unmarshal(trimmed, &anyMsg); err == nil {
			tc.Policies = append(tc.Policies, &anyMsg)
			continue
		}
		fp, ok := unknownAnyJSONFailure(i, trimmed)
		if !ok {
			return nil, nil, fmt.Errorf("unmarshal TelemetryCollector json: %w", origErr)
		}
		failed = append(failed, fp)
	}
	if len(failed) == 0 {
		return nil, nil, fmt.Errorf("unmarshal TelemetryCollector json: %w", origErr)
	}
	return &tc, failed, nil
}

func unknownAnyJSONFailure(index int, raw []byte) (googlepolicy.FailedPolicy, bool) {
	var peek map[string]json.RawMessage
	if err := json.Unmarshal(raw, &peek); err != nil {
		return googlepolicy.FailedPolicy{}, false
	}
	var typeURL string
	if rawType, ok := peek["@type"]; !ok || json.Unmarshal(rawType, &typeURL) != nil || typeURL == "" {
		return googlepolicy.FailedPolicy{}, false
	}
	if _, err := protoregistry.GlobalTypes.FindMessageByURL(typeURL); !errors.Is(err, protoregistry.NotFound) {
		return googlepolicy.FailedPolicy{}, false
	}
	var id string
	if rawID, ok := peek["id"]; ok {
		_ = json.Unmarshal(rawID, &id)
	}
	if id == "" {
		id = fmt.Sprintf("index_%d", index)
	}
	return googlepolicy.FailedPolicy{
		ID:   id,
		Type: typeNameFromURL(typeURL),
		Err:  fmt.Errorf("policy at index %d: %w: unknown proto type %q", index, googlepolicy.ErrPolicyTypeNotFound, typeURL),
	}, true
}

func typeNameFromURL(typeURL string) string {
	if idx := strings.LastIndexByte(typeURL, '/'); idx >= 0 && idx+1 < len(typeURL) {
		return typeURL[idx+1:]
	}
	return typeURL
}
