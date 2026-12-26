// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"container/list"
	"crypto/sha256"
	"errors"
	"sync"
	"time"
)

// ErrInvalidCache is returned by NewCache for a size or age that is not
// positive.
var ErrInvalidCache = errors.New("aianalyzer: invalid cache limits")

// Cache remembers classifier results for a limited time, least recently used
// first out. The key is a digest of the whole statement, so two statements that
// differ only in a literal do not share a result, and statement text is not
// retained. It is safe for concurrent use.
type Cache[V any] struct {
	mu    sync.Mutex
	max   int
	ttl   time.Duration
	now   func() time.Time
	order *list.List
	items map[[sha256.Size]byte]*list.Element
}

type cacheEntry[V any] struct {
	key     [sha256.Size]byte
	value   V
	expires time.Time
}

// NewCache returns a Cache of at most size results, each kept for ttl.
func NewCache[V any](size int, ttl time.Duration) (*Cache[V], error) {
	if size <= 0 || ttl <= 0 {
		return nil, ErrInvalidCache
	}
	return &Cache[V]{
		max: size, ttl: ttl, now: time.Now,
		order: list.New(),
		items: map[[sha256.Size]byte]*list.Element{},
	}, nil
}

// Get returns the result stored for the statement, if it has not expired.
func (c *Cache[V]) Get(statement string) (V, bool) {
	var zero V
	key := sha256.Sum256([]byte(statement))
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return zero, false
	}
	e := el.Value.(*cacheEntry[V])
	if !c.now().Before(e.expires) {
		c.order.Remove(el)
		delete(c.items, key)
		return zero, false
	}
	c.order.MoveToFront(el)
	return e.value, true
}

// Put stores a result, evicting the least recently used one when full.
func (c *Cache[V]) Put(statement string, v V) {
	key := sha256.Sum256([]byte(statement))
	c.mu.Lock()
	defer c.mu.Unlock()
	e := &cacheEntry[V]{key: key, value: v, expires: c.now().Add(c.ttl)}
	if el, ok := c.items[key]; ok {
		el.Value = e
		c.order.MoveToFront(el)
		return
	}
	c.items[key] = c.order.PushFront(e)
	if c.order.Len() > c.max {
		last := c.order.Back()
		c.order.Remove(last)
		delete(c.items, last.Value.(*cacheEntry[V]).key)
	}
}
