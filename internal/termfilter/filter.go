// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package termfilter removes from terminal output everything that does more
// than draw, for output that one user writes and another one sees.
package termfilter

import (
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Filter stands between the output of a watched session, which the
// watched user writes, and the watcher's terminal. Only what is named here gets
// through: characters, a few control characters and the sequences that draw.
// Everything else is dropped, so that nothing can set the title or the
// clipboard, make the terminal send input, or change it in a way that outlives
// the watching.
//
// Only whole characters and whole, allowed sequences are written, so the
// terminal reads them as the filter did.
type Filter struct {
	w     io.Writer
	state filterState
	// pending holds a character or sequence until it is complete.
	pending []byte
	// tooLong marks a control sequence that is read to its end and dropped.
	tooLong bool

	// What of the terminal has to be put back by restore.
	styled, shifted, margins, hidden, noWrap bool
	altScreen                                string
}

// New returns a filter that writes what it lets through to w.
func New(w io.Writer) *Filter { return &Filter{w: w} }

type filterState int

const (
	inText filterState = iota
	// inCharacter is inside a multi byte UTF-8 character.
	inCharacter
	afterEscape
	// inEscape is after the intermediate bytes of an escape sequence.
	inEscape
	inControl
	inString
	inStringEscape
)

const (
	esc      = 0x1b
	bel      = 0x07
	can      = 0x18
	sub      = 0x1a
	shiftOut = 0x0e
	shiftIn  = 0x0f
	// maxSequence is longer than any sequence that draws.
	maxSequence = 64
)

func (f *Filter) Write(p []byte) (int, error) {
	out := make([]byte, 0, len(p)+maxSequence)
	for _, b := range p {
		out = f.next(out, b)
	}
	if _, err := f.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Restore undoes what the allowed sequences left changed.
func (f *Filter) Restore() error {
	var out strings.Builder
	if f.altScreen != "" {
		out.WriteString("\x1b[?" + f.altScreen + "l")
	}
	if f.margins {
		// Resetting the margins moves the cursor.
		out.WriteString("\x1b7\x1b[r\x1b8")
	}
	if f.shifted {
		out.WriteString("\x0f\x1b(B\x1b)B")
	}
	if f.styled {
		out.WriteString("\x1b[m")
	}
	if f.hidden {
		out.WriteString("\x1b[?25h")
	}
	if f.noWrap {
		out.WriteString("\x1b[?7h")
	}
	if out.Len() == 0 {
		return nil
	}
	_, err := io.WriteString(f.w, out.String())
	return err
}

func (f *Filter) next(out []byte, b byte) []byte {
	switch f.state {
	case inCharacter:
		if b&0xc0 != 0x80 {
			// Cut short: the character is dropped.
			f.state = inText
			return f.next(out, b)
		}
		f.pending = append(f.pending, b)
		if !utf8.FullRune(f.pending) {
			return out
		}
		f.state = inText
		r, size := utf8.DecodeRune(f.pending)
		// U+0080 to U+009F are the eight bit controls.
		if (r == utf8.RuneError && size == 1) || (r >= 0x80 && r <= 0x9f) {
			return out
		}
		return append(out, f.pending...)

	case afterEscape:
		switch {
		case b == '[':
			f.state, f.pending, f.tooLong = inControl, f.pending[:0], false
		case b == ']' || b == 'P' || b == 'X' || b == '^' || b == '_' || b == 'k':
			// These carry a string: a title, the clipboard, device control.
			f.state = inString
		case b >= 0x20 && b <= 0x2f:
			f.state, f.pending = inEscape, append(f.pending[:0], b)
		case b >= 0x30 && b <= 0x7e:
			// Save and restore the cursor, and move down or up a line.
			if strings.IndexByte("78DEM", b) >= 0 {
				out = append(out, esc, b)
			}
			f.state = inText
		default:
			f.state = inText
			return f.next(out, b)
		}

	case inEscape:
		switch {
		case b >= 0x20 && b <= 0x2f && len(f.pending) < maxSequence:
			f.pending = append(f.pending, b)
		case b >= 0x30 && b <= 0x7e:
			// Only the choice between ASCII and line drawing characters.
			if s := string(f.pending); (s == "(" || s == ")") && (b == 'B' || b == '0') {
				out = append(out, esc, f.pending[0], b)
				f.shifted = true
			}
			f.state = inText
		default:
			f.state = inText
			return f.next(out, b)
		}

	case inControl:
		switch {
		case b >= 0x20 && b <= 0x3f:
			if len(f.pending) < maxSequence {
				f.pending = append(f.pending, b)
			} else {
				f.tooLong = true
			}
		case b >= 0x40 && b <= 0x7e:
			f.state = inText
			if !f.tooLong {
				out = f.control(out, string(f.pending), b)
			}
		default:
			f.state = inText
			return f.next(out, b)
		}

	case inString:
		switch b {
		case bel, can, sub:
			f.state = inText
		case '\r', '\n':
			// No title or clipboard spans lines. Ending here keeps a string
			// that is never closed from hiding what the user does next.
			f.state = inText
			return f.next(out, b)
		case esc:
			f.state = inStringEscape
		}

	case inStringEscape:
		f.state = afterEscape
		if b == '\\' {
			f.state = inText
			return out
		}
		return f.next(out, b)

	default:
		switch {
		case b == esc:
			f.state = afterEscape
		case b == '\b' || b == '\t' || b == '\n' || b == '\r':
			out = append(out, b)
		case b == shiftOut || b == shiftIn:
			f.shifted = true
			out = append(out, b)
		case b >= 0x20 && b < 0x7f:
			out = append(out, b)
		case b >= 0x80:
			// A byte that does not start a character, among them the raw eight
			// bit controls, is dropped.
			if utf8.RuneStart(b) && b >= 0xc2 && b <= 0xf4 {
				f.state, f.pending = inCharacter, append(f.pending[:0], b)
			}
		}
	}
	return out
}

// displayModes are the private modes that change only what is shown: autowrap,
// cursor blinking and visibility, and the alternate screen.
var displayModes = []int{7, 12, 25, 47, 1047, 1048, 1049}

// control appends the control sequence with these parameters and final byte, if
// it is one that draws.
func (f *Filter) control(out []byte, params string, final byte) []byte {
	rest, private := strings.CutPrefix(params, "?")
	var values []int
	if rest != "" {
		for _, field := range strings.FieldsFunc(rest, func(r rune) bool { return r == ';' || r == ':' }) {
			// Atoi alone would take a sign, which is an intermediate byte here.
			v, err := strconv.Atoi(field)
			if err != nil || len(field) > 4 || field[0] < '0' {
				return out
			}
			values = append(values, v)
		}
		if strings.Trim(rest, "0123456789;:") != "" {
			return out
		}
	}
	switch {
	case private:
		if (final != 'h' && final != 'l') || len(values) == 0 {
			return out
		}
		for _, v := range values {
			if !slices.Contains(displayModes, v) {
				return out
			}
		}
		set := final == 'h'
		for _, v := range values {
			switch v {
			case 7:
				f.noWrap = !set
			case 25:
				f.hidden = !set
			case 47, 1047, 1049:
				f.altScreen = ""
				if set {
					f.altScreen = strconv.Itoa(v)
				}
			}
		}
	case strings.IndexByte("ABCDEFGHILMPSXZ@abdef`", final) >= 0:
		// Cursor movement, scrolling and editing of the screen.
	case final == 'm':
		f.styled = true
	case final == 'J' || final == 'K':
		// 3 J would erase the watcher's scrollback.
		if strings.ContainsAny(params, ";:") || (len(values) == 1 && values[0] > 2) {
			return out
		}
	case final == 'T':
		// With more parameters, empty ones too, this starts mouse tracking.
		if strings.ContainsAny(params, ";:") {
			return out
		}
	case final == 'r':
		if len(values) > 2 {
			return out
		}
		f.margins = true
	case final == 's' || final == 'u':
		// Save and restore the cursor. With parameters they mean other things.
		if params != "" {
			return out
		}
	default:
		return out
	}
	out = append(append(out, esc, '['), params...)
	return append(out, final)
}
