// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package reviewdb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/go-kms-wrapping/v2/extras/structwrapping"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/paktek123/hadd/internal/util"
)

const (
	reviewProjectQuery = `
select t.project_id
  from guardrail_review r
  join target_all_subtypes t on t.public_id = r.target_id
 where r.public_id = @id and r.command_hash = @hash and r.state = 'pending' and r.expire_time > now()`

	insertCommandQuery = `
insert into guardrail_review_command (review_id, project_id, ct_command, key_id)
values (@id, @project, @ct, @key)
on conflict (review_id) do nothing`

	selectCommandQuery = `
select c.project_id, c.ct_command, c.key_id
  from guardrail_review_command c
  join guardrail_review r on r.public_id = c.review_id
 where c.review_id = @id
   and r.state in ('pending', 'approved')
   and r.expire_time > now()`

	deleteExpiredCommandsQuery = `
delete from guardrail_review_command c
 using guardrail_review r
 where r.public_id = c.review_id and r.expire_time <= now()`
)

// CommandStore keeps what the approver of a review is shown: the command after
// the masking detectors, encrypted with the database key of the target's
// project. The command as typed is never stored. The database deletes the
// command when the review is denied, used or marked expired; a controller job
// (RegisterJob) deletes those of reviews that lapsed without either.
//
// The controller stores the command when a worker asks about it; nothing reads
// one yet. CommandStore authorizes nobody: a caller of Get must check that the reader may approve the review.
type CommandStore struct {
	reader db.Reader
	writer db.Writer
	kms    kms.GetWrapperer
}

// NewCommandStore returns a CommandStore. All arguments are required.
func NewCommandStore(r db.Reader, w db.Writer, k kms.GetWrapperer) (*CommandStore, error) {
	if util.IsNil(r) || util.IsNil(w) || util.IsNil(k) {
		return nil, ErrStore
	}
	return &CommandStore{reader: r, writer: w, kms: k}, nil
}

// CommandView is a command as an approver is shown it.
type CommandView struct {
	// Text is printable ASCII and line feeds only. A backslash is doubled, a
	// tab is \t and every other character is \u{hex}, so that look-alike and
	// invisible characters show as what they are.
	Text string
	// Masked reports that the masking detectors replaced part of the command,
	// so the approver does not see all of what would run.
	Masked bool
}

// sealedCommand is what is encrypted. The review id is inside the ciphertext so
// that the command of one row is not accepted in another.
type sealedCommand struct {
	ReviewID string `json:"review_id"`
	Command  string `json:"command"`
	Masked   bool   `json:"masked"`
}

type commandEnvelope struct {
	CtCommand []byte `wrapping:"ct,command"`
	Command   []byte `wrapping:"pt,command"`
}

// Keep stores the command of the pending review reviewID. The command must be
// the exact bytes the review is bound to: it is hashed here and refused when it
// differs, so that a caller cannot show an approver another command than the one
// the approval releases. Keeping the same command again changes nothing.
func (s *CommandStore) Keep(ctx context.Context, reviewID string, command []byte) error {
	if reviewID == "" || len(command) == 0 || len(command) > guardrails.MaxCommandLen || !utf8.Valid(command) {
		return ErrInvalid
	}
	sum := sha256.Sum256(command)
	projectID, found, err := s.projectOf(ctx, reviewID, hex.EncodeToString(sum[:]))
	switch {
	case err != nil:
		return err
	case !found:
		return ErrNotFound
	}
	masked, err := mask(command)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(sealedCommand{ReviewID: reviewID, Command: string(masked), Masked: !bytes.Equal(masked, command)})
	if err != nil {
		return ErrInvalid
	}
	defer clear(plain)
	wrapper, keyID, err := s.wrapper(ctx, projectID)
	if err != nil {
		return err
	}
	env := &commandEnvelope{Command: plain}
	if err := structwrapping.WrapStruct(ctx, wrapper, env); err != nil {
		return ErrStore
	}
	if _, err := s.writer.Exec(ctx, insertCommandQuery, []any{
		sql.Named("id", reviewID), sql.Named("project", projectID),
		sql.Named("ct", env.CtCommand), sql.Named("key", keyID),
	}); err != nil {
		return ErrStore
	}
	return nil
}

func (s *CommandStore) projectOf(ctx context.Context, reviewID, hash string) (string, bool, error) {
	rows, err := s.reader.Query(ctx, reviewProjectQuery, []any{sql.Named("id", reviewID), sql.Named("hash", hash)})
	if err != nil {
		return "", false, ErrStore
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return "", false, ErrStore
		}
		return "", false, nil
	}
	var projectID string
	if err := rows.Scan(&projectID); err != nil {
		return "", false, ErrStore
	}
	return projectID, true, nil
}

// Get returns the command of an open review. It returns ErrNotFound when there
// is none; an approver must not be able to approve such a review.
func (s *CommandStore) Get(ctx context.Context, reviewID string) (CommandView, error) {
	if reviewID == "" {
		return CommandView{}, ErrInvalid
	}
	rows, err := s.reader.Query(ctx, selectCommandQuery, []any{sql.Named("id", reviewID)})
	if err != nil {
		return CommandView{}, ErrStore
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return CommandView{}, ErrStore
		}
		return CommandView{}, ErrNotFound
	}
	var projectID, keyID string
	var ct []byte
	if err := rows.Scan(&projectID, &ct, &keyID); err != nil {
		return CommandView{}, ErrStore
	}
	wrapper, err := s.kms.GetWrapper(ctx, projectID, kms.KeyPurposeDatabase, kms.WithKeyId(keyID))
	if err != nil {
		return CommandView{}, ErrStore
	}
	env := &commandEnvelope{CtCommand: ct}
	if err := structwrapping.UnwrapStruct(ctx, wrapper, env); err != nil {
		return CommandView{}, ErrStore
	}
	defer clear(env.Command)
	var c sealedCommand
	if err := json.Unmarshal(env.Command, &c); err != nil || c.ReviewID != reviewID {
		return CommandView{}, ErrStore
	}
	return CommandView{Text: show(c.Command), Masked: c.Masked}, nil
}

// DeleteExpired deletes the commands of lapsed reviews and returns how many
// rows it deleted.
func (s *CommandStore) DeleteExpired(ctx context.Context) (int, error) {
	n, err := s.writer.Exec(ctx, deleteExpiredCommandsQuery, nil)
	if err != nil {
		return 0, ErrStore
	}
	return n, nil
}

// wrapper returns the current database key of the project and its version id.
func (s *CommandStore) wrapper(ctx context.Context, projectID string) (wrapping.Wrapper, string, error) {
	wrapper, err := s.kms.GetWrapper(ctx, projectID, kms.KeyPurposeDatabase)
	if err != nil {
		return nil, "", ErrStore
	}
	keyID, err := wrapper.KeyId(ctx)
	if err != nil || keyID == "" {
		return nil, "", ErrStore
	}
	return wrapper, keyID, nil
}

// mask passes the command through the default masking detectors.
func mask(command []byte) ([]byte, error) {
	var out bytes.Buffer
	m, err := masking.New(&out)
	if err != nil {
		return nil, ErrStore
	}
	if _, err := m.Write(command); err != nil {
		return nil, ErrStore
	}
	if err := m.Close(); err != nil {
		return nil, ErrStore
	}
	return out.Bytes(), nil
}

// show writes s as CommandView.Text describes.
func show(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\n' || (c >= 0x20 && c < 0x7f):
			b.WriteRune(c)
		default:
			fmt.Fprintf(&b, `\u{%X}`, c)
		}
	}
	return b.String()
}
