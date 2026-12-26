// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A number before a card can form a valid window with the start of the card.
// Every digit of the card must still be covered, without overlapping spans.
func TestCardDetector_NumberBeforeCard(t *testing.T) {
	const card = "4111 1111 1111 1111"
	for n := 10000; n < 10500; n++ {
		in := fmt.Sprintf("%d %s\n", n, card)
		start := strings.Index(in, card)
		covered := make([]bool, len(in))
		last := 0
		for _, s := range CardDetector().Find([]byte(in)) {
			assert.GreaterOrEqual(t, s.Start, last, in)
			last = s.End
			for i := s.Start; i < s.End; i++ {
				covered[i] = true
			}
		}
		for i := start; i < start+len(card); i++ {
			if !covered[i] {
				t.Fatalf("card digit at %d left visible in %q", i, in)
			}
		}
	}
}
