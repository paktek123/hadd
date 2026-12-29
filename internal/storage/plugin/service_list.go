// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"time"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/listtoken"
	"github.com/paktek123/hadd/internal/pagination"
	"github.com/paktek123/hadd/internal/types/resource"
)

// List returns the first page of the storage buckets of the scopes that pass
// filterItemFn, newest first, with a token to continue.
func List(
	ctx context.Context,
	grantsHash []byte,
	pageSize int,
	filterItemFn pagination.ListFilterFunc[*StorageBucket],
	repo *Repository,
	scopeIds []string,
) (*pagination.ListResponse[*StorageBucket], error) {
	const op = "plugin.List"
	if repo == nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing repo")
	}
	items := func(ctx context.Context, last *StorageBucket, limit int) ([]*StorageBucket, time.Time, error) {
		return repo.listPage(ctx, scopeIds, time.Time{}, last, limit)
	}
	return pagination.List(ctx, grantsHash, pageSize, filterItemFn, items, repo.estimatedCount)
}

// ListContinue returns the page the token asks for: the next page of a listing,
// or the changes and deletions since it. The token must be one for storage
// buckets.
func ListContinue(
	ctx context.Context,
	grantsHash []byte,
	pageSize int,
	filterItemFn pagination.ListFilterFunc[*StorageBucket],
	tok *listtoken.Token,
	repo *Repository,
	scopeIds []string,
) (*pagination.ListResponse[*StorageBucket], error) {
	const op = "plugin.ListContinue"
	switch {
	case repo == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing repo")
	case tok == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing token")
	case tok.ResourceType != resource.StorageBucket:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "token did not have a storage bucket resource type")
	}

	// page lists from the previous page's last item, which for the first page
	// of a request is the one in the token.
	page := func(updatedAfter time.Time, fromToken bool) pagination.ListItemsFunc[*StorageBucket] {
		return func(ctx context.Context, last *StorageBucket, limit int) ([]*StorageBucket, time.Time, error) {
			if last == nil && fromToken {
				item, err := tok.LastItem(ctx)
				if err != nil {
					return nil, time.Time{}, err
				}
				last = allocStorageBucket()
				last.PublicId = item.GetPublicId()
				last.CreateTime = item.GetCreateTime()
				last.UpdateTime = item.GetUpdateTime()
			}
			return repo.listPage(ctx, scopeIds, updatedAfter, last, limit)
		}
	}
	// The lookback covers transactions that were still open at the last read.
	deleted := func(ctx context.Context, since time.Time) ([]string, time.Time, error) {
		return repo.listDeletedIds(ctx, since.Add(-globals.RefreshReadLookbackDuration))
	}

	switch st := tok.Subtype.(type) {
	case *listtoken.PaginationToken:
		return pagination.ListPage(ctx, grantsHash, pageSize, filterItemFn, page(time.Time{}, true), repo.estimatedCount, tok)
	case *listtoken.StartRefreshToken:
		since := st.PreviousPhaseUpperBound.Add(-globals.RefreshReadLookbackDuration)
		return pagination.ListRefresh(ctx, grantsHash, pageSize, filterItemFn, page(since, false), repo.estimatedCount, deleted, tok)
	case *listtoken.RefreshToken:
		since := st.PhaseLowerBound.Add(-globals.RefreshReadLookbackDuration)
		return pagination.ListRefreshPage(ctx, grantsHash, pageSize, filterItemFn, page(since, true), repo.estimatedCount, deleted, tok)
	default:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "unexpected list token")
	}
}
