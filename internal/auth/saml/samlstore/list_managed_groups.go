// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlstore

import (
	"context"
	"time"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/auth"
	"github.com/paktek123/hadd/internal/db/timestamp"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/listtoken"
	"github.com/paktek123/hadd/internal/pagination"
	"github.com/paktek123/hadd/internal/types/resource"
)

// pageItem is what a page of updated groups starts after.
type pageItem interface {
	GetPublicId() string
	GetUpdateTime() *timestamp.Timestamp
}

type groupFilter = pagination.ListFilterFunc[auth.ManagedGroup]

func toGroups(in []*ManagedGroup) []auth.ManagedGroup {
	var out []auth.ManagedGroup
	for _, g := range in {
		out = append(out, g)
	}
	return out
}

func checkList(ctx context.Context, op errors.Op, grantsHash []byte, pageSize int, fn groupFilter, repo *Repository, authMethodId string) error {
	if len(grantsHash) == 0 || pageSize < 1 || fn == nil || repo == nil || authMethodId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "grants hash, page size, filter, repository and auth method are required")
	}
	return nil
}

func (r *Repository) createdItems(authMethodId string, first pagination.Item) pagination.ListItemsFunc[auth.ManagedGroup] {
	return func(ctx context.Context, last auth.ManagedGroup, limit int) ([]auth.ManagedGroup, time.Time, error) {
		after := last
		if after == nil && first != nil {
			after = &ManagedGroup{PublicId: first.GetPublicId(), CreateTime: first.GetCreateTime()}
		}
		groups, now, err := r.ListManagedGroupsPage(ctx, authMethodId, limit, after)
		return toGroups(groups), now, err
	}
}

func (r *Repository) updatedItems(authMethodId string, lowerBound time.Time, first pagination.Item) pagination.ListItemsFunc[auth.ManagedGroup] {
	return func(ctx context.Context, last auth.ManagedGroup, limit int) ([]auth.ManagedGroup, time.Time, error) {
		var after pageItem
		switch {
		case last != nil:
			g, ok := last.(*ManagedGroup)
			if !ok {
				return nil, time.Time{}, errors.New(ctx, errors.Internal, "samlstore.updatedItems", "unexpected item")
			}
			after = g
		case first != nil:
			after = first
		}
		// Look back far enough to see writes that were in flight.
		groups, now, err := r.ListManagedGroupsUpdated(ctx, authMethodId, lowerBound.Add(-globals.RefreshReadLookbackDuration), limit, after)
		return toGroups(groups), now, err
	}
}

func (r *Repository) deletedSince(ctx context.Context, since time.Time) ([]string, time.Time, error) {
	return r.listDeletedManagedGroupIds(ctx, since.Add(-globals.RefreshReadLookbackDuration))
}

// ListManagedGroups returns the first page of the method's managed groups.
func ListManagedGroups(ctx context.Context, grantsHash []byte, pageSize int, fn groupFilter, repo *Repository, authMethodId string) (*pagination.ListResponse[auth.ManagedGroup], error) {
	const op = "samlstore.ListManagedGroups"
	if err := checkList(ctx, op, grantsHash, pageSize, fn, repo, authMethodId); err != nil {
		return nil, err
	}
	return pagination.List(ctx, grantsHash, pageSize, fn, repo.createdItems(authMethodId, nil), repo.estimatedManagedGroupCount)
}

// ListManagedGroupsNextPage returns a following page of the initial listing.
func ListManagedGroupsNextPage(ctx context.Context, grantsHash []byte, pageSize int, fn groupFilter, tok *listtoken.Token, repo *Repository, authMethodId string) (*pagination.ListResponse[auth.ManagedGroup], error) {
	const op = "samlstore.ListManagedGroupsNextPage"
	if err := checkList(ctx, op, grantsHash, pageSize, fn, repo, authMethodId); err != nil {
		return nil, err
	}
	if tok == nil || tok.ResourceType != resource.ManagedGroup {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "not a managed group token")
	}
	if _, ok := tok.Subtype.(*listtoken.PaginationToken); !ok {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "not a pagination token")
	}
	last, err := tok.LastItem(ctx)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return pagination.ListPage(ctx, grantsHash, pageSize, fn, repo.createdItems(authMethodId, last), repo.estimatedManagedGroupCount, tok)
}

// ListManagedGroupsRefresh returns what changed since an earlier listing.
func ListManagedGroupsRefresh(ctx context.Context, grantsHash []byte, pageSize int, fn groupFilter, tok *listtoken.Token, repo *Repository, authMethodId string) (*pagination.ListResponse[auth.ManagedGroup], error) {
	const op = "samlstore.ListManagedGroupsRefresh"
	if err := checkList(ctx, op, grantsHash, pageSize, fn, repo, authMethodId); err != nil {
		return nil, err
	}
	if tok == nil || tok.ResourceType != resource.ManagedGroup {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "not a managed group token")
	}
	start, ok := tok.Subtype.(*listtoken.StartRefreshToken)
	if !ok {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "not a start refresh token")
	}
	return pagination.ListRefresh(ctx, grantsHash, pageSize, fn, repo.updatedItems(authMethodId, start.PreviousPhaseUpperBound, nil),
		repo.estimatedManagedGroupCount, repo.deletedSince, tok)
}

// ListManagedGroupsRefreshPage returns a following page of a refresh.
func ListManagedGroupsRefreshPage(ctx context.Context, grantsHash []byte, pageSize int, fn groupFilter, tok *listtoken.Token, repo *Repository, authMethodId string) (*pagination.ListResponse[auth.ManagedGroup], error) {
	const op = "samlstore.ListManagedGroupsRefreshPage"
	if err := checkList(ctx, op, grantsHash, pageSize, fn, repo, authMethodId); err != nil {
		return nil, err
	}
	if tok == nil || tok.ResourceType != resource.ManagedGroup {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "not a managed group token")
	}
	refresh, ok := tok.Subtype.(*listtoken.RefreshToken)
	if !ok {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "not a refresh token")
	}
	last, err := tok.LastItem(ctx)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return pagination.ListRefreshPage(ctx, grantsHash, pageSize, fn, repo.updatedItems(authMethodId, refresh.PhaseLowerBound, last),
		repo.estimatedManagedGroupCount, repo.deletedSince, tok)
}
