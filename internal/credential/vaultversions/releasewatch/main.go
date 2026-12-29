// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Command releasewatch reads Vault release tags, one per line, and prints the
// versions to test: every one newer than all tested versions, and the newest
// patch of an older tested release line (major.minor). The scheduled workflow
// .github/workflows/vault-release-watch.yml opens an issue for each.
//
// The optional argument is a file of the versions that already have an issue,
// one X.Y.Z per line. They are left out before the output is bounded, so that
// filed but untested versions do not hide newer ones.
//
// The tags come from outside the project. Only an exact vX.Y.Z is read, and
// what is printed is rebuilt from the three numbers, so no other text passes
// through.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/paktek123/hadd/internal/credential/vaultversions"
)

// maxReported bounds the issues one run can open. The oldest go first, and the
// rest follow on later runs.
const maxReported = 5

var versionRe = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$`)

type version [3]int

func (v version) String() string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

type line [2]int

func (v version) line() line { return line{v[0], v[1]} }

func compare(a, b version) int { return slices.Compare(a[:], b[:]) }

func parse(s string) (version, bool) {
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return version{}, false
	}
	var v version
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return version{}, false
		}
		v[i] = n
	}
	return v, true
}

// newer returns the releases in tags that are later than the latest tested
// version, and for each older tested release line its newest release if that is
// later than the tested patch of the line. Versions in filed are left out. At
// most maxReported are returned, oldest first.
func newer(tags io.Reader, tested, filed []string) ([]string, error) {
	var latest version
	lines := map[line]version{}
	for _, t := range tested {
		v, ok := parse(t)
		if !ok {
			return nil, errors.New("the tested version list has an entry that is not X.Y.Z")
		}
		if compare(v, latest) > 0 {
			latest = v
		}
		if compare(v, lines[v.line()]) > 0 {
			lines[v.line()] = v
		}
	}
	if latest == (version{}) {
		return nil, errors.New("the tested version list is empty")
	}
	var found []version
	patches := map[line]version{}
	read := 0
	s := bufio.NewScanner(tags)
	for s.Scan() {
		rest, ok := strings.CutPrefix(s.Text(), "v")
		if !ok {
			continue
		}
		v, ok := parse(rest)
		if !ok {
			continue
		}
		read++
		if compare(v, latest) > 0 {
			found = append(found, v)
			continue
		}
		if t, ok := lines[v.line()]; ok && compare(v, t) > 0 && compare(v, patches[v.line()]) > 0 {
			patches[v.line()] = v
		}
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("reading release tags: %w", err)
	}
	// No release at all means the source changed, not that nothing is new.
	if read == 0 {
		return nil, errors.New("no release tags were read")
	}
	for _, v := range patches {
		found = append(found, v)
	}
	slices.SortFunc(found, compare)
	found = slices.Compact(found)
	found = slices.DeleteFunc(found, func(v version) bool {
		return slices.Contains(filed, v.String())
	})
	out := []string{}
	for _, v := range found[:min(len(found), maxReported)] {
		out = append(out, v.String())
	}
	return out, nil
}

// readFiled returns the lines of the file named by the first argument, or
// nothing without one.
func readFiled(args []string) ([]string, error) {
	switch len(args) {
	case 0:
		return nil, nil
	case 1:
		b, err := os.ReadFile(args[0])
		if err != nil {
			return nil, fmt.Errorf("reading the filed versions: %w", err)
		}
		return strings.Fields(string(b)), nil
	default:
		return nil, errors.New("usage: releasewatch [filed-versions-file] < tags")
	}
}

func main() {
	filed, err := readFiled(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasewatch:", err)
		os.Exit(1)
	}
	out, err := newer(os.Stdin, vaultversions.Supported(), filed)
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasewatch:", err)
		os.Exit(1)
	}
	for _, v := range out {
		fmt.Println(v)
	}
}
