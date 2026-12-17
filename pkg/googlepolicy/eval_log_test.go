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

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubFilterPolicy struct {
	name  string
	calls int
	fn    func(LogContext) FilterResult
}

func (s *stubFilterPolicy) PolicyName() string       { return s.name }
func (s *stubFilterPolicy) PolicyType() string       { return "stub_filter" }
func (s *stubFilterPolicy) PolicyClass() PolicyClass { return PolicyClassTransformation }
func (s *stubFilterPolicy) Validate() error          { return nil }
func (s *stubFilterPolicy) TargetSignals() []Signal  { return []Signal{SignalLogs} }
func (s *stubFilterPolicy) FilterLog(ctx LogContext) FilterResult {
	s.calls++
	return s.fn(ctx)
}

type stubTransformPolicy struct {
	name          string
	matches       bool
	modifyOnStage TransformStage
	stagesSeen    []TransformStage
	observed      bool
	unobserved    bool
}

func (s *stubTransformPolicy) PolicyName() string       { return s.name }
func (s *stubTransformPolicy) PolicyType() string       { return "stub_transform" }
func (s *stubTransformPolicy) PolicyClass() PolicyClass { return PolicyClassTransformation }
func (s *stubTransformPolicy) Validate() error          { return nil }
func (s *stubTransformPolicy) TargetSignals() []Signal  { return []Signal{SignalLogs} }
func (s *stubTransformPolicy) MatchesLog(LogContext) bool {
	return s.matches
}
func (s *stubTransformPolicy) TransformLog(LogContext) TransformResult {
	return TransformNoMatch
}
func (s *stubTransformPolicy) TransformLogStage(stage TransformStage, _ LogContext) TransformResult {
	s.unobserved = true
	s.stagesSeen = append(s.stagesSeen, stage)
	if stage == s.modifyOnStage {
		return TransformModified
	}
	return TransformNoMatch
}
func (s *stubTransformPolicy) TransformLogStageObserved(stage TransformStage, _ LogContext, onStep func(TransformStepResult)) TransformResult {
	s.observed = true
	s.stagesSeen = append(s.stagesSeen, stage)
	if stage == s.modifyOnStage {
		onStep(TransformStepResult{Target: "t", Applied: true, Reason: "ok"})
		return TransformModified
	}
	return TransformNoMatch
}

type recordingObserver struct {
	matches    []string
	passDone   map[int]FilterResult
	transforms []string
	steps      []TransformStepResult
}

func (r *recordingObserver) OnFilterMatch(_ int, policyID string, _ FilterResult) {
	r.matches = append(r.matches, policyID)
}
func (r *recordingObserver) OnFilterPassDone(pass int, decision FilterResult) {
	if r.passDone == nil {
		r.passDone = map[int]FilterResult{}
	}
	r.passDone[pass] = decision
}
func (r *recordingObserver) OnTransformMatch(_ int, policyID string) {
	r.transforms = append(r.transforms, policyID)
}
func (r *recordingObserver) OnTransformStep(_ int, _ TransformStage, step TransformStepResult) {
	r.steps = append(r.steps, step)
}

func TestEvalLog_FilterKeepShortCircuitsOnlyWhenUnobserved(t *testing.T) {
	keep := &stubFilterPolicy{name: "01-keep", fn: func(LogContext) FilterResult { return FilterKeep }}
	drop := &stubFilterPolicy{name: "02-drop", fn: func(LogContext) FilterResult { return FilterDrop }}

	dropped, modified := EvalLog(LogContext{}, []LogFilterPolicyEvaluator{keep, drop}, nil, nil)
	assert.False(t, dropped)
	assert.False(t, modified)
	assert.Equal(t, 1, keep.calls)
	assert.Equal(t, 0, drop.calls, "unobserved path should short-circuit on FilterKeep")

	obs := &recordingObserver{}
	dropped, modified = EvalLog(LogContext{}, []LogFilterPolicyEvaluator{keep, drop}, nil, obs)
	assert.False(t, dropped)
	assert.False(t, modified)
	assert.Equal(t, 2, keep.calls)
	assert.Equal(t, 1, drop.calls, "observed path should evaluate all filters")
	assert.Equal(t, []string{"01-keep", "02-drop"}, obs.matches)
	assert.Equal(t, FilterKeep, obs.passDone[1])
}

func TestEvalLog_StagesAndPass2(t *testing.T) {
	// Pass 1 returns NoMatch; Pass 2 returns Drop.
	dropOnSecond := &stubFilterPolicy{name: "01-drop-after", fn: func(LogContext) FilterResult { return FilterNoMatch }}
	dropOnSecond.fn = func(LogContext) FilterResult {
		if dropOnSecond.calls >= 2 {
			return FilterDrop
		}
		return FilterNoMatch
	}
	tp := &stubTransformPolicy{name: "01-tx", matches: true, modifyOnStage: TransformStageAdd}
	obs := &recordingObserver{}

	dropped, modified := EvalLog(LogContext{}, []LogFilterPolicyEvaluator{dropOnSecond}, []LogTransformPolicyEvaluator{tp}, obs)
	assert.True(t, dropped)
	assert.True(t, modified)
	assert.True(t, tp.observed)
	assert.False(t, tp.unobserved)
	assert.Equal(t, []TransformStage{TransformStageRename, TransformStageAdd, TransformStageRemove, TransformStageRedact}, tp.stagesSeen)
	assert.Equal(t, FilterNoMatch, obs.passDone[1])
	assert.Equal(t, FilterDrop, obs.passDone[2])
	assert.Equal(t, []string{"01-tx"}, obs.transforms)
	require.Len(t, obs.steps, 1)
}
