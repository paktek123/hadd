// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeClassifier func(context.Context, string) (Level, error)

func (f fakeClassifier) Classify(ctx context.Context, s string) (Level, error) { return f(ctx, s) }

func TestAnalyzerEvaluate(t *testing.T) {
	ctx := context.Background()
	table, err := NewTable(map[Level]Action{LevelLow: ActionAllow, LevelMedium: ActionWarn, LevelHigh: ActionRequireApproval})
	require.NoError(t, err)
	trigger, err := NewTrigger([]string{"delete"})
	require.NoError(t, err)
	var sent []string
	var answer Level
	var answerErr error
	newAnalyzer := func(t *testing.T, maxCalls int, c Classifier) *Analyzer {
		cache, err := NewCache[Level](10, time.Minute)
		require.NoError(t, err)
		if c == nil {
			c = fakeClassifier(func(_ context.Context, s string) (Level, error) {
				sent = append(sent, s)
				return answer, answerErr
			})
		}
		a, err := NewAnalyzer(Config{Classifier: c, Trigger: trigger, Table: table, Cache: cache, Timeout: time.Second, MaxCalls: maxCalls})
		require.NoError(t, err)
		return a
	}

	a := newAnalyzer(t, 2, nil)
	assert.Equal(t, Verdict{Action: ActionAllow, Reason: ReasonNotTriggered}, a.Evaluate(ctx, "select 1"))
	assert.Empty(t, sent)

	answer = LevelHigh
	const stmt = "delete from t where token = 'canary'"
	assert.Equal(t, Verdict{ActionRequireApproval, LevelHigh, ReasonClassified}, a.Evaluate(ctx, stmt))
	require.Len(t, sent, 1)
	assert.NotContains(t, sent[0], "canary")
	assert.Equal(t, Verdict{ActionRequireApproval, LevelHigh, ReasonCached}, a.Evaluate(ctx, stmt))

	// Failures block, because a level can stop a statement, and are not cached.
	answer = Level("harmless")
	assert.Equal(t, Verdict{Action: ActionBlock, Reason: ReasonClassifierError}, a.Evaluate(ctx, "delete from u"))
	assert.Equal(t, Verdict{Action: ActionBlock, Reason: ReasonBudgetSpent}, a.Evaluate(ctx, "delete from u"))
	assert.Equal(t, ReasonCached, a.Evaluate(ctx, stmt).Reason, "a spent budget still serves the cache")
	assert.Len(t, sent, 2)

	answer, answerErr = LevelLow, errors.New("canary")
	assert.Equal(t, ActionBlock, newAnalyzer(t, 9, nil).Evaluate(ctx, "delete from v").Action)
	assert.Equal(t, ReasonUnredactable, newAnalyzer(t, 9, nil).Evaluate(ctx, "delete "+strings.Repeat("x", MaxStatementBytes)).Reason)

	late := fakeClassifier(func(ctx context.Context, _ string) (Level, error) {
		<-ctx.Done()
		return LevelLow, nil
	})
	slow := newAnalyzer(t, 9, late)
	slow.cfg.Timeout = time.Millisecond
	assert.Equal(t, Verdict{Action: ActionBlock, Reason: ReasonClassifierError}, slow.Evaluate(ctx, "delete from w"))

	var none *Analyzer
	assert.Equal(t, ActionBlock, none.Evaluate(ctx, "delete").Action)
	_, err = NewAnalyzer(Config{})
	assert.ErrorIs(t, err, ErrInvalidConfig)
}
