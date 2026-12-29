// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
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
		a, err := NewAnalyzer(Config{
			Classifier: c, Trigger: trigger, Table: table, Cache: cache, Timeout: time.Second, MaxCalls: maxCalls,
			Auditor: &fakeAuditor{}, SessionId: "s_1", TargetId: "tssh_1",
		})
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

type fakeAuditor struct {
	mu     sync.Mutex
	err    error
	events []Event
}

func (f *fakeAuditor) Audit(ctx context.Context, e Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.events = append(f.events, e)
	return f.err
}

func TestAnalyzerAudit(t *testing.T) {
	table, err := NewTable(map[Level]Action{LevelLow: ActionAllow, LevelMedium: ActionAllow, LevelHigh: ActionAllow})
	require.NoError(t, err)
	trigger, err := NewTrigger([]string{"delete"})
	require.NoError(t, err)
	cache, err := NewCache[Level](10, time.Minute)
	require.NoError(t, err)
	auditor := &fakeAuditor{}
	cfg := Config{
		Classifier: fakeClassifier(func(context.Context, string) (Level, error) { return LevelLow, nil }),
		Trigger:    trigger, Table: table, Cache: cache, Timeout: time.Second, MaxCalls: 9,
		Auditor: auditor, SessionId: "s_1", TargetId: "tssh_1",
	}
	for name, mod := range map[string]func(*Config){
		"auditor": func(c *Config) { c.Auditor = nil },
		"session": func(c *Config) { c.SessionId = "" },
		"target":  func(c *Config) { c.TargetId = "" },
	} {
		bad := cfg
		mod(&bad)
		_, err := NewAnalyzer(bad)
		assert.ErrorIs(t, err, ErrInvalidConfig, name)
	}
	a, err := NewAnalyzer(cfg)
	require.NoError(t, err)

	a.Evaluate(context.Background(), "select 1")
	assert.Empty(t, auditor.events, "an untriggered statement is not an event")

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	v := a.Evaluate(cancelled, "delete from canary")
	require.Len(t, auditor.events, 1, "a cancelled session still records")
	e := auditor.events[0]
	assert.False(t, e.Timestamp.IsZero())
	e.Timestamp = time.Time{}
	assert.Equal(t, Event{SessionId: "s_1", TargetId: "tssh_1", Action: v.Action, Level: v.Level, Reason: v.Reason}, e)
	assert.NotContains(t, fmt.Sprintf("%+v", auditor.events), "canary")

	auditor.err = errors.New("canary")
	assert.Equal(t, Verdict{Action: ActionBlock, Reason: ReasonAuditError}, a.Evaluate(context.Background(), "delete from t"),
		"an allowed statement is blocked when it can not be recorded")
}
