// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Command releasewatch reads Vault release tags, one per line, and prints the
// versions that are newer than every tested one. The scheduled workflow
// .github/workflows/vault-release-watch.yml opens an issue for each.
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

// maxReported bounds the issues one run can open. The oldest go first, so the
// rest follow once those versions are tested.
const maxReported = 5

var versionRe = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$`)

type version [3]int

func (v version) String() string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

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
// version, oldest first. Older lines that still get patches are not reported.
func newer(tags io.Reader, tested []string) ([]string, error) {
	var latest version
	for _, t := range tested {
		v, ok := parse(t)
		if !ok {
			return nil, errors.New("the tested version list has an entry that is not X.Y.Z")
		}
		if compare(v, latest) > 0 {
			latest = v
		}
	}
	if latest == (version{}) {
		return nil, errors.New("the tested version list is empty")
	}
	var found []version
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
		}
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("reading release tags: %w", err)
	}
	// No release at all means the source changed, not that nothing is new.
	if read == 0 {
		return nil, errors.New("no release tags were read")
	}
	slices.SortFunc(found, compare)
	found = slices.Compact(found)
	out := []string{}
	for _, v := range found[:min(len(found), maxReported)] {
		out = append(out, v.String())
	}
	return out, nil
}

func main() {
	out, err := newer(os.Stdin, vaultversions.Supported())
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasewatch:", err)
		os.Exit(1)
	}
	for _, v := range out {
		fmt.Println(v)
	}
}
