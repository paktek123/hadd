// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Get and list of registered session recordings.

package session_recordings

import (
	"context"
	"time"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/scopes"
	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/session_recordings"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/common/scopeids"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/db/timestamp"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/listtoken"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/recording/records"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/types/resource"
	"github.com/paktek123/hadd/internal/types/scope"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// RepositoryFn returns the repository of session recordings.
type RepositoryFn func() (*records.Repository, error)

// servedActions are the actions on a recording that the service implements.
// authorized_actions never lists another one.
var servedActions = action.NewActionSet(action.NoOp, action.Read, action.Download)

// servedActionsFor are the servedActions of a recording of a target of type
// targetType. A recording of an ssh target is downloaded with the download
// action, and one of an rdp target with download-rdp.
func servedActionsFor(targetType string) action.ActionSet {
	switch targetType {
	case "ssh":
		return servedActions
	case "rdp":
		return action.NewActionSet(action.NoOp, action.Read, action.DownloadRdp)
	default:
		return action.NewActionSet(action.NoOp, action.Read)
	}
}

// GetSessionRecording returns a recording by its id or the id of its session.
func (s Service) GetSessionRecording(ctx context.Context, req *pbs.GetSessionRecordingRequest) (*pbs.GetSessionRecordingResponse, error) {
	const op = "session_recordings.(Service).GetSessionRecording"
	id := handlers.Id(req.GetId())
	if !handlers.ValidId(id, globals.SessionRecordingPrefix) && !handlers.ValidId(id, globals.SessionPrefix) {
		return nil, handlers.InvalidArgumentErrorf("Improperly formatted identifier.", map[string]string{globals.IdField: "Improperly formatted field."})
	}
	repo, err := s.repoFn()
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	rec, err := repo.Lookup(ctx, req.GetId())
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if rec == nil {
		return nil, handlers.NotFoundError()
	}
	authResults := auth.Verify(ctx, resource.SessionRecording,
		auth.WithAction(action.Read), auth.WithId(rec.PublicId), auth.WithScopeId(rec.ScopeId))
	if authResults.Error != nil {
		return nil, authResults.Error
	}
	item, ok := toProto(ctx, rec, authResults, authResults.Scope, action.Read)
	if !ok {
		return nil, handlers.ForbiddenError()
	}
	return &pbs.GetSessionRecordingResponse{Item: item}, nil
}

// ListSessionRecordings lists the recordings of the scopes the caller may list
// them in.
func (s Service) ListSessionRecordings(ctx context.Context, req *pbs.ListSessionRecordingsRequest) (*pbs.ListSessionRecordingsResponse, error) {
	const op = "session_recordings.(Service).ListSessionRecordings"
	if !handlers.ValidId(handlers.Id(req.GetScopeId()), scope.Org.Prefix()) && req.GetScopeId() != scope.Global.String() {
		return nil, handlers.InvalidArgumentErrorf("Improperly formatted identifier.", map[string]string{globals.ScopeIdField: "Must be global or an org scope id."})
	}
	authResults := s.listAuthResult(ctx, req.GetScopeId(), req.GetRecursive())
	if authResults.Error != nil {
		// A recursive request may be allowed in scopes below a forbidden one.
		denied := authResults.Error == handlers.ForbiddenError() || authResults.Error == handlers.UnauthenticatedError()
		if !denied || !req.GetRecursive() || !authResults.AuthenticationFinished {
			return nil, authResults.Error
		}
	}
	scopeIds, scopeInfoMap, err := scopeids.GetListingScopeIds(
		ctx, s.iamRepoFn, authResults, req.GetScopeId(), resource.SessionRecording, req.GetRecursive())
	if err != nil {
		return nil, err
	}

	if len(scopeIds) == 0 {
		return nil, handlers.ForbiddenError()
	}

	pageSize := int(s.maxPageSize)
	if req.GetPageSize() != 0 && uint(req.GetPageSize()) < s.maxPageSize {
		pageSize = int(req.GetPageSize())
	}
	grantsHash, err := authResults.GrantsHash(ctx)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	var tok *listtoken.Token
	sortBy := "created_time"
	if req.GetListToken() != "" {
		if tok, err = handlers.ParseListToken(ctx, req.GetListToken(), resource.SessionRecording, grantsHash); err != nil {
			return nil, err
		}
		if _, ok := tok.Subtype.(*listtoken.PaginationToken); !ok {
			sortBy = "updated_time"
		}
	}
	repo, err := s.repoFn()
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}

	output := func(ctx context.Context, rec *records.Recording) (*pb.SessionRecording, bool) {
		return toProto(ctx, rec, authResults, scopeInfoMap[rec.ScopeId], action.List)
	}
	filter := func(ctx context.Context, rec *records.Recording) (bool, error) {
		_, ok := output(ctx, rec)
		return ok, nil
	}
	listResp, err := repo.List(ctx, grantsHash, pageSize, filter, tok, scopeIds)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}

	resp := &pbs.ListSessionRecordingsResponse{
		Items:        make([]*pb.SessionRecording, 0, len(listResp.Items)),
		EstItemCount: uint32(listResp.EstimatedItemCount),
		RemovedIds:   listResp.DeletedIds,
		ResponseType: "delta",
		SortBy:       sortBy,
		SortDir:      "desc",
	}
	if listResp.CompleteListing {
		resp.ResponseType = "complete"
	}
	for _, rec := range listResp.Items {
		if item, ok := output(ctx, rec); ok {
			resp.Items = append(resp.Items, item)
		}
	}
	if listResp.ListToken != nil {
		if resp.ListToken, err = handlers.MarshalListToken(ctx, listResp.ListToken, pbs.ResourceType_RESOURCE_TYPE_SESSION_RECORDING); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

func (s Service) listAuthResult(ctx context.Context, scopeId string, recursive bool) auth.VerifyResults {
	res := auth.VerifyResults{}
	repo, err := s.iamRepoFn()
	if err != nil {
		res.Error = err
		return res
	}
	scp, err := repo.LookupScope(ctx, scopeId)
	if err != nil {
		res.Error = err
		return res
	}
	if scp == nil {
		res.Error = handlers.NotFoundError()
		return res
	}
	return auth.Verify(ctx, resource.SessionRecording,
		auth.WithAction(action.List), auth.WithRecursive(recursive), auth.WithScopeId(scopeId))
}

// toProto returns the caller's view of rec, or false when the caller has no
// action on it.
func toProto(ctx context.Context, rec *records.Recording, authResults auth.VerifyResults, scopeInfo *scopes.ScopeInfo, a action.Type) (*pb.SessionRecording, bool) {
	res := perms.Resource{
		Type:          resource.SessionRecording,
		Id:            rec.PublicId,
		ScopeId:       rec.ScopeId,
		ParentScopeId: scopeInfo.GetParentScopeId(),
	}
	actions := authResults.FetchActionSetForId(ctx, rec.PublicId, servedActionsFor(rec.Target.Type), auth.WithResource(&res))
	if len(actions) == 0 {
		return nil, false
	}
	fields := authResults.FetchOutputFields(res, a).SelfOrDefaults(authResults.UserId)

	out := &pb.SessionRecording{}
	set := func(field string, apply func()) {
		if fields.Has(field) {
			apply()
		}
	}
	set(globals.IdField, func() { out.Id = rec.PublicId })
	set(globals.ScopeField, func() { out.Scope = scopeInfo })
	set(globals.SessionIdField, func() { out.SessionId = rec.SessionId })
	set(globals.StorageBucketIdField, func() { out.StorageBucketId = rec.StorageBucketId })
	set("bytes_up", func() { out.BytesUp = rec.BytesUp })
	set("bytes_down", func() { out.BytesDown = rec.BytesDown })
	set(globals.CreatedTimeField, func() { out.CreatedTime = protoTime(rec.CreateTime) })
	set(globals.UpdatedTimeField, func() { out.UpdatedTime = protoTime(rec.UpdateTime) })
	set(globals.StartTimeField, func() { out.StartTime = protoTime(rec.StartTime) })
	set(globals.EndTimeField, func() { out.EndTime = protoTime(rec.EndTime) })
	set(globals.DurationField, func() {
		if rec.StartTime != nil && rec.EndTime != nil {
			out.Duration = durationpb.New(asTime(rec.EndTime).Sub(asTime(rec.StartTime)))
		}
	})
	set(globals.TypeField, func() { out.Type = rec.Target.Type })
	set(globals.StateField, func() { out.State = rec.State })
	set(globals.ErrorDetailsField, func() { out.ErrorDetails = rec.ErrorDetails })
	set(globals.EndpointField, func() { out.Endpoint = rec.Endpoint })
	set("retain_until", func() { out.RetainUntil = protoTime(rec.RetainUntil) })
	set("delete_after", func() { out.DeleteAfter = protoTime(rec.DeleteAfter) })
	set("masking_rule_set_hashes", func() { out.MaskingRuleSetHashes = rec.MaskingRuleSetHashes })
	set("create_time_values", func() { out.CreateTimeValues = createTimeValues(rec) })
	set(globals.AuthorizedActionsField, func() { out.AuthorizedActions = actions.Strings() })
	return out, true
}

func createTimeValues(rec *records.Recording) *pb.ValuesAtTime {
	u, t := rec.User, rec.Target
	attrs, err := structpb.NewStruct(map[string]any{"default_port": t.DefaultPort})
	if err != nil {
		attrs = nil
	}
	return &pb.ValuesAtTime{
		User: &pb.User{Id: u.Id, Name: u.Name, Description: u.Description, Scope: scopeAt(u.Scope)},
		Target: &pb.Target{
			Id:                     t.Id,
			Name:                   t.Name,
			Description:            t.Description,
			Scope:                  scopeAt(t.Scope),
			SessionMaxSeconds:      t.SessionMaxSeconds,
			SessionConnectionLimit: t.SessionConnectionLimit,
			WorkerFilter:           t.WorkerFilter,
			EgressWorkerFilter:     t.EgressWorkerFilter,
			IngressWorkerFilter:    t.IngressWorkerFilter,
			Type:                   t.Type,
			Attrs:                  &pb.Target_Attributes{Attributes: attrs},
		},
	}
}

func scopeAt(s records.Scope) *scopes.ScopeInfo {
	return &scopes.ScopeInfo{Id: s.Id, Type: s.Type, Name: s.Name, Description: s.Description, ParentScopeId: s.ParentId}
}

func protoTime(t *timestamp.Timestamp) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return t.GetTimestamp()
}

func asTime(t *timestamp.Timestamp) time.Time { return t.GetTimestamp().AsTime() }
