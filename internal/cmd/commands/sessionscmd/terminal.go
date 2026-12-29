// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionscmd

import (
	"io"
)

// The output of a watched session is written by the person being watched, so it
// is not handed to the watcher's terminal as it is. Text, colors and cursor
// movement pass. Sequences that act on the terminal itself are removed: those
// that carry strings (such as setting the title or the clipboard) and those
// that make the terminal answer, or be resized or moved.
type terminalFilter struct {
	w     io.Writer
	state filterState
	// seq holds a control sequence until its last byte shows what it is.
	seq []byte
}

type filterState int

const (
	inText filterState = iota
	afterEscape
	inControl
	inString
	inStringEscape
	// afterC2 is after the first byte of a UTF-8 encoded C1 control, or of
	// an ordinary character from U+0080 to U+00BF.
	afterC2
)

const (
	esc = 0x1b
	bel = 0x07
	// maxSequence is longer than any real control sequence.
	maxSequence = 64
)

func (f *terminalFilter) Write(p []byte) (int, error) {
	out := make([]byte, 0, len(p)+maxSequence)
	for _, b := range p {
		out = f.next(out, b)
	}
	if _, err := f.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *terminalFilter) next(out []byte, b byte) []byte {
	switch f.state {
	case afterEscape:
		switch {
		case b == '[':
			f.state, f.seq = inControl, append(f.seq[:0], esc, '[')
		case b == ']' || b == 'P' || b == 'X' || b == '^' || b == '_':
			f.state = inString
		case b == 'Z' || b == 'c':
			// Identify and full reset.
			f.state = inText
		case b == esc:
		case b >= 0x20 && b <= 0x2f:
			// An intermediate byte, as in the character set selections.
			out = append(out, esc, b)
			f.state = inText
		case b >= 0x30 && b <= 0x7e:
			out = append(out, esc, b)
			f.state = inText
		default:
			f.state = inText
			return f.next(out, b)
		}
	case inControl:
		switch {
		case b >= 0x40 && b <= 0x7e:
			// n and c ask for a report, t moves or resizes the window and
			// reports its title, x asks for settings.
			if b != 'n' && b != 'c' && b != 't' && b != 'x' {
				out = append(append(out, f.seq...), b)
			}
			f.state = inText
		case b >= 0x20 && b <= 0x3f && len(f.seq) < maxSequence:
			// $ introduces requests for modes and settings.
			f.seq = append(f.seq, b)
		case b == esc:
			f.state = afterEscape
		default:
			f.state = inText
		}
	case inString:
		switch b {
		case bel, 0x18, 0x1a:
			f.state = inText
		case esc:
			f.state = inStringEscape
		}
	case inStringEscape:
		if b == '\\' {
			f.state = inText
			return out
		}
		f.state = afterEscape
		return f.next(out, b)
	case afterC2:
		f.state = inText
		switch {
		case b == 0x9b:
			f.state, f.seq = inControl, append(f.seq[:0], esc, '[')
		case b == 0x90 || b == 0x98 || b == 0x9d || b == 0x9e || b == 0x9f:
			f.state = inString
		case b >= 0x80 && b <= 0x9f:
		case b >= 0xa0 && b <= 0xbf:
			out = append(out, 0xc2, b)
		default:
			return f.next(out, b)
		}
	default:
		switch b {
		case esc:
			f.state = afterEscape
		case 0xc2:
			f.state = afterC2
		case 0x05:
			// Enquiry makes some terminals answer.
		default:
			out = append(out, b)
		}
	}
	return out
}
