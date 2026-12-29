// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package records

import (
	"context"
	"time"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/listtoken"
	"github.com/paktek123/hadd/internal/pagination"
)

// List returns a page of the recordings of scopeIds. tok is nil for the first
// page, and otherwise the list token of the previous response.
func (r *Repository) List(
	ctx context.Context,
	grantsHash []byte,
	pageSize int,
	filter pagination.ListFilterFunc[*Recording],
	tok *listtoken.Token,
	scopeIds []string,
) (*pagination.ListResponse[*Recording], error) {
	const op = "records.(Repository).List"

	// items lists after the given page item, or from the token's last
	// item on the first call for a token that has one.
	items := func(updatedAfter time.Time, fromToken bool) pagination.ListItemsFunc[*Recording] {
		return func(ctx context.Context, lastPageItem *Recording, limit int) ([]*Recording, time.Time, error) {
			var after pagination.Item
			switch {
			case lastPageItem != nil:
				after = lastPageItem
			case fromToken:
				last, err := tok.LastItem(ctx)
				if err != nil {
					return nil, time.Time{}, err
				}
				after = last
			}
			return r.list(ctx, scopeIds, updatedAfter, after, limit)
		}
	}
	// The lookback covers changes of transactions that were still open during
	// an earlier request.
	deleted := func(ctx context.Context, since time.Time) ([]string, time.Time, error) {
		return r.deletedIds(ctx, since.Add(-globals.RefreshReadLookbackDuration))
	}

	if tok == nil {
		return pagination.List(ctx, grantsHash, pageSize, filter, items(time.Time{}, false), r.estimatedCount)
	}
	switch st := tok.Subtype.(type) {
	case *listtoken.PaginationToken:
		return pagination.ListPage(ctx, grantsHash, pageSize, filter, items(time.Time{}, true), r.estimatedCount, tok)
	case *listtoken.StartRefreshToken:
		after := st.PreviousPhaseUpperBound.Add(-globals.RefreshReadLookbackDuration)
		return pagination.ListRefresh(ctx, grantsHash, pageSize, filter, items(after, false), r.estimatedCount, deleted, tok)
	case *listtoken.RefreshToken:
		after := st.PhaseLowerBound.Add(-globals.RefreshReadLookbackDuration)
		return pagination.ListRefreshPage(ctx, grantsHash, pageSize, filter, items(after, true), r.estimatedCount, deleted, tok)
	default:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "unexpected list token subtype")
	}
}
