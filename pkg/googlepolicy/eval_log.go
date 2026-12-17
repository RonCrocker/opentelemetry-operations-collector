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

package googlepolicy

// LogEvalObserver receives per-policy and per-step callbacks during EvalLog.
// Callers on the live collector hot path pass nil to enable FilterKeep
// short-circuiting and avoid per-step observation overhead.
type LogEvalObserver interface {
	// OnFilterMatch is called for each LogFilterPolicy that returns FilterKeep
	// or FilterDrop during filter pass 1 (pre-transform) or pass 2 (post-transform).
	OnFilterMatch(pass int, policyID string, result FilterResult)
	// OnFilterPassDone is called at the end of a filter pass (when at least one
	// filter policy is configured) with the overall decision: FilterKeep,
	// FilterDrop, or FilterNoMatch (pass-through).
	OnFilterPassDone(pass int, decision FilterResult)
	// OnTransformMatch is called once per matching LogTransformPolicy in the
	// order they appear in transformPolicies, with the zero-based matchIndex
	// later passed to OnTransformStep.
	OnTransformMatch(matchIndex int, policyID string)
	// OnTransformStep is called for each operation reported by a matching
	// ObservedLogTransformPolicyEvaluator during the given transform stage.
	OnTransformStep(matchIndex int, stage TransformStage, step TransformStepResult)
}

// EvalLog evaluates filterPolicies and transformPolicies against ctx and
// returns (dropped, modified).
//
// Filter policies are evaluated first (Pass 1); dropped records never enter
// transformation. Surviving records evaluate each LogTransformPolicy's matchers
// once against the pre-transform record, then execute matching policies in
// global stage order (Rename -> Add -> Remove -> Redact), preserving the slice
// order of transformPolicies (callers should pass them sorted by ascending
// PolicyName()). If any transform modifies the record, filter policies are
// re-evaluated (Pass 2) against the post-transform record.
//
// When observer is nil, filter evaluation short-circuits on the first
// FilterKeep and transforms invoke TransformLogStage directly.
func EvalLog(
	ctx LogContext,
	filterPolicies []LogFilterPolicyEvaluator,
	transformPolicies []LogTransformPolicyEvaluator,
	observer LogEvalObserver,
) (dropped, modified bool) {
	if len(filterPolicies) > 0 {
		if evalLogFilters(ctx, filterPolicies, 1, observer) {
			return true, false
		}
	}

	if len(transformPolicies) == 0 {
		return false, false
	}

	// Evaluate matchers once against the pre-transform record before any stage
	// mutates ctx. Stack-allocate the common case to avoid heap churn on the
	// live collector path.
	var matchedBuf [16]LogTransformPolicyEvaluator
	matched := matchedBuf[:0]
	for _, tp := range transformPolicies {
		if tp.MatchesLog(ctx) {
			idx := len(matched)
			matched = append(matched, tp)
			if observer != nil {
				observer.OnTransformMatch(idx, tp.PolicyName())
			}
		}
	}
	if len(matched) == 0 {
		return false, false
	}

	for _, stage := range [...]TransformStage{
		TransformStageRename,
		TransformStageAdd,
		TransformStageRemove,
		TransformStageRedact,
	} {
		for i, tp := range matched {
			var stageModified bool
			if observer != nil {
				if obs, ok := tp.(ObservedLogTransformPolicyEvaluator); ok {
					stageModified = obs.TransformLogStageObserved(stage, ctx, func(step TransformStepResult) {
						observer.OnTransformStep(i, stage, step)
					}) == TransformModified
				} else {
					stageModified = tp.TransformLogStage(stage, ctx) == TransformModified
				}
			} else {
				stageModified = tp.TransformLogStage(stage, ctx) == TransformModified
			}
			if stageModified {
				modified = true
			}
		}
	}

	if modified && len(filterPolicies) > 0 {
		if evalLogFilters(ctx, filterPolicies, 2, observer) {
			return true, true
		}
	}

	return false, modified
}

func evalLogFilters(
	ctx LogContext,
	filterPolicies []LogFilterPolicyEvaluator,
	pass int,
	observer LogEvalObserver,
) bool {
	if observer == nil {
		var hasDrop bool
		for _, p := range filterPolicies {
			switch p.FilterLog(ctx) {
			case FilterKeep:
				return false
			case FilterDrop:
				hasDrop = true
			}
		}
		return hasDrop
	}

	var hasKeep, hasDrop bool
	for _, p := range filterPolicies {
		res := p.FilterLog(ctx)
		if res == FilterKeep {
			hasKeep = true
			observer.OnFilterMatch(pass, p.PolicyName(), res)
		} else if res == FilterDrop {
			hasDrop = true
			observer.OnFilterMatch(pass, p.PolicyName(), res)
		}
	}
	switch {
	case hasKeep:
		observer.OnFilterPassDone(pass, FilterKeep)
		return false
	case hasDrop:
		observer.OnFilterPassDone(pass, FilterDrop)
		return true
	default:
		observer.OnFilterPassDone(pass, FilterNoMatch)
		return false
	}
}
