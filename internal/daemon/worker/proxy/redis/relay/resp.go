// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
)

const (
	// maxCommand bounds the arguments of one command.
	maxCommand = 16 << 20
	maxArgs    = 1 << 16
	// maxLine bounds a header line or a simple reply. It is the size of the
	// readers' buffers.
	maxLine  = 64 << 10
	maxDepth = 32
	// maxLength bounds a length or a count of a reply.
	maxLength = 1 << 31
)

var errMalformed = fmt.Errorf("%w: malformed data", ErrRefused)

// readLine returns the next line without its CRLF. The slice is valid until the
// next read.
func readLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	switch {
	case err == bufio.ErrBufferFull:
		return nil, errMalformed
	case err == io.EOF && len(line) > 0:
		return nil, io.ErrUnexpectedEOF
	case err != nil:
		return nil, err
	case len(line) < 2 || line[len(line)-2] != '\r':
		return nil, errMalformed
	}
	return line[:len(line)-2], nil
}

// number reads digits only: no sign and no space.
func number(b []byte, limit int) (int, bool) {
	if len(b) == 0 || len(b) > 10 {
		return 0, false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(string(b))
	return n, err == nil && n <= limit
}

// header reads a line of the form <kind><number>.
func header(r *bufio.Reader, kind byte, limit int) (int, error) {
	line, err := readLine(r)
	if err != nil {
		return 0, err
	}
	if len(line) == 0 || line[0] != kind {
		return 0, errMalformed
	}
	n, ok := number(line[1:], limit)
	if !ok {
		return 0, errMalformed
	}
	return n, nil
}

// readCommand reads one command: an array of bulk strings. Inline commands are
// refused. io.EOF means the client ended between commands.
func readCommand(r *bufio.Reader) ([][]byte, error) {
	count, err := header(r, '*', maxArgs)
	if err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, errMalformed
	}
	var args [][]byte
	left := maxCommand
	for range count {
		n, err := header(r, '$', left)
		if err != nil {
			return nil, unexpected(err)
		}
		left -= n
		// Grown as it arrives, so that a length alone allocates nothing.
		var b bytes.Buffer
		if _, err := io.CopyN(&b, r, int64(n)+2); err != nil {
			return nil, unexpected(err)
		}
		arg := b.Bytes()
		if string(arg[n:]) != "\r\n" {
			return nil, errMalformed
		}
		args = append(args, arg[:n])
	}
	return args, nil
}

func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func encode(args ...[]byte) []byte {
	b := fmt.Appendf(nil, "*%d\r\n", len(args))
	for _, a := range args {
		b = fmt.Appendf(b, "$%d\r\n", len(a))
		b = append(append(b, a...), '\r', '\n')
	}
	return b
}

// copyReply passes one reply from src to dst without holding it, and returns
// the prefix of an error reply. Push messages and streamed types are refused.
func copyReply(dst io.Writer, src *bufio.Reader, depth int) (errorCode string, err error) {
	if depth > maxDepth {
		return "", errMalformed
	}
	line, err := readLine(src)
	if err != nil {
		return "", unexpected(err)
	}
	if len(line) == 0 {
		return "", errMalformed
	}
	kind, rest := line[0], line[1:]
	if kind == '-' {
		errorCode = prefix(rest)
	}
	// The line is used before the next read overwrites it.
	n, ok := 0, false
	switch kind {
	case '$', '!', '=', '*', '~', '%', '|':
		null := string(rest) == "-1" && (kind == '$' || kind == '*')
		if n, ok = number(rest, maxLength); !ok && !null {
			return "", errMalformed
		}
	case '+', '-', ':', ',', '(', '#', '_':
	default:
		return "", errMalformed
	}
	if _, err := dst.Write(line); err != nil {
		return "", err
	}
	if _, err := io.WriteString(dst, "\r\n"); err != nil {
		return "", err
	}
	if !ok {
		return errorCode, nil
	}
	switch kind {
	case '$', '!', '=':
		if kind == '!' {
			p, err := src.Peek(min(n, 32))
			if err != nil {
				return "", unexpected(err)
			}
			errorCode = prefix(p)
		}
		if _, err := io.CopyN(dst, src, int64(n)); err != nil {
			return "", unexpected(err)
		}
		end, err := readLine(src)
		if err != nil {
			return "", unexpected(err)
		}
		if len(end) != 0 {
			return "", errMalformed
		}
		_, err = io.WriteString(dst, "\r\n")
		return errorCode, err
	case '%', '|':
		n *= 2
	}
	for range n {
		if _, err := copyReply(dst, src, depth+1); err != nil {
			return "", err
		}
	}
	// An attribute comes before the reply it describes.
	if kind == '|' {
		return copyReply(dst, src, depth+1)
	}
	return "", nil
}

// prefix is the first word of an error reply. An empty one is still an error.
func prefix(b []byte) string {
	word, _, _ := bytes.Cut(b, []byte(" "))
	if len(word) == 0 || len(word) > 32 {
		return "other"
	}
	return string(word)
}
