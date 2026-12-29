// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/source"
)

// Verification errors. Their text is fixed: it never holds script content, a
// repository address or a cause.
var (
	// ErrRepository covers an unknown repository and one the scope may not use,
	// so the two cannot be told apart.
	ErrRepository = fmt.Errorf("%w: the repository is not available in this scope", ErrInvalid)
	ErrFetch      = fmt.Errorf("%w: the pinned script could not be fetched", ErrInvalid)
	ErrScript     = fmt.Errorf("%w: the script at the pinned commit was rejected", ErrInvalid)
)

// maxFetches bounds the fetches one controller runs at a time.
const maxFetches = 4

// ScriptVerifier returns the SHA-256 of the script d pins in repository, after
// checking that the scope of d may use the repository and that the script
// passes the same checks a run applies.
type ScriptVerifier interface {
	Verify(ctx context.Context, d runbook.StoredDefinition, repository string) (string, error)
}

// Verifier is the ScriptVerifier over the operator's repositories.
type Verifier struct {
	fetcher source.Fetcher
	// scopes maps a repository id to the scopes allowed to use it.
	scopes map[string][]string
	slots  chan struct{}
}

// NewVerifier returns a Verifier. A repository with no scopes is usable by none.
func NewVerifier(f source.Fetcher, scopes map[string][]string) (*Verifier, error) {
	if f == nil {
		return nil, errors.New("runbooks: a fetcher is required")
	}
	return &Verifier{fetcher: f, scopes: scopes, slots: make(chan struct{}, maxFetches)}, nil
}

// Verify implements ScriptVerifier.
func (v *Verifier) Verify(ctx context.Context, d runbook.StoredDefinition, repository string) (string, error) {
	if !slices.Contains(v.scopes[repository], d.ScopeId) {
		return "", ErrRepository
	}
	select {
	case v.slots <- struct{}{}:
		defer func() { <-v.slots }()
	case <-ctx.Done():
		return "", ErrFetch
	}
	script, _, err := source.Get(ctx, v.fetcher, repository, d.SourceCommitSHA, d.ScriptPath, source.Limits{})
	if err != nil {
		return "", ErrFetch
	}
	out, err := runbook.NewStoredDefinition(d.Id, d.ScopeId, runbook.Definition{
		Name: d.Name, Description: d.Description, Interpreter: d.Interpreter,
		Parameters: d.Parameters, Selector: d.Selector, Script: script,
	}, d.SourceCommitSHA, d.ScriptPath)
	if err != nil {
		return "", ErrScript
	}
	return out.ScriptSHA256, nil
}

// WithScriptVerifier lets definitions name a repository.
func WithScriptVerifier(v ScriptVerifier) Option {
	return func(s *Service) { s.verifier = v }
}

// verify records on d the hash of the script it pins in repository.
func (s *Service) verify(ctx context.Context, d *runbook.StoredDefinition, repository string) error {
	if s.verifier == nil || !runbook.ValidRepositoryId(repository) {
		return ErrRepository
	}
	hash, err := s.verifier.Verify(ctx, *d, repository)
	if err != nil {
		return err
	}
	d.Repository, d.ScriptSHA256 = repository, hash
	return nil
}
