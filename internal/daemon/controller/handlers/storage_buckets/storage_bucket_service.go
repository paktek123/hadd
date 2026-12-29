// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package storage_buckets

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/plugins"
	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/scopes"
	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/storagebuckets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/mr-tron/base58"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/daemon/controller/common/scopeids"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/listtoken"
	"github.com/paktek123/hadd/internal/pagination"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/requests"
	storageplugin "github.com/paktek123/hadd/internal/storage/plugin"
	"github.com/paktek123/hadd/internal/storage/plugin/store"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/types/resource"
	"github.com/paktek123/hadd/internal/types/scope"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

var (
	// IdActions contains the set of actions that can be performed on
	// individual resources
	IdActions = action.NewActionSet(
		action.NoOp,
		action.Read,
		action.Update,
		action.Delete,
	)

	// CollectionActions contains the set of actions that can be performed on
	// this collection
	CollectionActions = action.NewActionSet(
		action.Create,
		action.List,
	)
)

const (
	// pluginSubtype is the type of every storage bucket.
	pluginSubtype = "plugin"

	accessKeyIdKey     = "access_key_id"
	secretAccessKeyKey = "secret_access_key"
	roleArnKey         = "role_arn"
)

func init() {
	// TODO: refactor to remove IdActions and CollectionActions package variables
	action.RegisterResource(resource.StorageBucket, IdActions, CollectionActions)
}

// NewServiceFn returns the storage bucket service. storagePlugins holds the
// storage plugins the controller can call, by plugin id.
var NewServiceFn = func(ctx context.Context,
	pluginStorageRepoFn common.PluginStorageBucketRepoFactory,
	iamRepoFn common.IamRepoFactory,
	pluginRepoFn common.PluginRepoFactory,
	storagePlugins map[string]plgpb.StoragePluginServiceClient,
	maxPageSize uint,
	controllerExt intglobals.ControllerExtension,
) (pbs.StorageBucketServiceServer, error) {
	const op = "storage_buckets.NewService"
	switch {
	case pluginStorageRepoFn == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing storage bucket repository")
	case iamRepoFn == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing iam repository")
	case pluginRepoFn == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing plugin repository")
	}
	if maxPageSize == 0 {
		maxPageSize = uint(globals.DefaultMaxPageSize)
	}
	return Service{
		repoFn:         pluginStorageRepoFn,
		iamRepoFn:      iamRepoFn,
		pluginRepoFn:   pluginRepoFn,
		storagePlugins: storagePlugins,
		maxPageSize:    maxPageSize,
	}, nil
}

// Service handles the storage bucket API.
type Service struct {
	pbs.UnsafeStorageBucketServiceServer

	repoFn         common.PluginStorageBucketRepoFactory
	iamRepoFn      common.IamRepoFactory
	pluginRepoFn   common.PluginRepoFactory
	storagePlugins map[string]plgpb.StoragePluginServiceClient
	maxPageSize    uint
}

var _ pbs.StorageBucketServiceServer = (*Service)(nil)

// ListStorageBuckets implements the interface pbs.StorageBucketServiceServer.
func (s Service) ListStorageBuckets(ctx context.Context, req *pbs.ListStorageBucketsRequest) (*pbs.ListStorageBucketsResponse, error) {
	const op = "storage_buckets.(Service).ListStorageBuckets"
	if err := validateListRequest(ctx, req); err != nil {
		return nil, err
	}
	authResults := s.authResult(ctx, req.GetScopeId(), action.List, req.GetRecursive())
	if authResults.Error != nil {
		// A recursive list may still be allowed in child scopes.
		denied := authResults.Error == handlers.ForbiddenError() || authResults.Error == handlers.UnauthenticatedError()
		if !denied || !req.GetRecursive() || !authResults.AuthenticationFinished {
			return nil, authResults.Error
		}
	}
	scopeIds, scopeInfoMap, err := scopeids.GetListingScopeIds(ctx, s.iamRepoFn, authResults, req.GetScopeId(), resource.StorageBucket, req.GetRecursive())
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	pageSize := int(s.maxPageSize)
	if req.GetPageSize() != 0 && uint(req.GetPageSize()) < s.maxPageSize {
		pageSize = int(req.GetPageSize())
	}

	pluginCache := map[string]*plugins.PluginInfo{}
	toItem := func(ctx context.Context, sb *storageplugin.StorageBucket) (*pb.StorageBucket, bool, error) {
		res := perms.Resource{
			Type:          resource.StorageBucket,
			Id:            sb.GetPublicId(),
			ScopeId:       sb.GetScopeId(),
			ParentScopeId: scopeInfoMap[sb.GetScopeId()].GetParentScopeId(),
		}
		authorizedActions := authResults.FetchActionSetForId(ctx, sb.GetPublicId(), IdActions, auth.WithResource(&res)).Strings()
		if len(authorizedActions) == 0 {
			return nil, false, nil
		}
		outputFields := authResults.FetchOutputFields(res, action.List).SelfOrDefaults(authResults.UserId)
		plg, ok := pluginCache[sb.GetPluginId()]
		if !ok {
			var err error
			if plg, err = s.pluginInfo(ctx, sb.GetPluginId()); err != nil {
				return nil, false, err
			}
			pluginCache[sb.GetPluginId()] = plg
		}
		item, err := toProto(ctx, sb, outputFields, scopeInfoMap[sb.GetScopeId()], plg, authorizedActions)
		if err != nil {
			return nil, false, err
		}
		return item, true, nil
	}

	filterItemFn := func(context.Context, *storageplugin.StorageBucket) (bool, error) { return true, nil }
	if req.GetFilter() != "" {
		filter, err := handlers.NewFilter(ctx, req.GetFilter())
		if err != nil {
			return nil, err
		}
		filterItemFn = func(ctx context.Context, sb *storageplugin.StorageBucket) (bool, error) {
			item, ok, err := toItem(ctx, sb)
			if err != nil || !ok {
				return false, err
			}
			return filter.Match(item), nil
		}
	}

	repo, err := s.repoFn()
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	grantsHash, err := authResults.GrantsHash(ctx)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	var listResp *pagination.ListResponse[*storageplugin.StorageBucket]
	sortBy := "created_time"
	if req.GetListToken() == "" {
		listResp, err = storageplugin.List(ctx, grantsHash, pageSize, filterItemFn, repo, scopeIds)
	} else {
		var tok *listtoken.Token
		tok, err = handlers.ParseListToken(ctx, req.GetListToken(), resource.StorageBucket, grantsHash)
		if err != nil {
			return nil, err
		}
		if _, ok := tok.Subtype.(*listtoken.PaginationToken); !ok {
			sortBy = "updated_time"
		}
		listResp, err = storageplugin.ListContinue(ctx, grantsHash, pageSize, filterItemFn, tok, repo, scopeIds)
	}
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}

	items := make([]*pb.StorageBucket, 0, len(listResp.Items))
	for _, sb := range listResp.Items {
		item, ok, err := toItem(ctx, sb)
		if err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		if ok {
			items = append(items, item)
		}
	}
	respType := "delta"
	if listResp.CompleteListing {
		respType = "complete"
	}
	resp := &pbs.ListStorageBucketsResponse{
		Items:        items,
		EstItemCount: uint32(listResp.EstimatedItemCount),
		RemovedIds:   listResp.DeletedIds,
		ResponseType: respType,
		SortBy:       sortBy,
		SortDir:      "desc",
	}
	if listResp.ListToken != nil {
		if resp.ListToken, err = handlers.MarshalListToken(ctx, listResp.ListToken, pbs.ResourceType_RESOURCE_TYPE_STORAGE_BUCKET); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// GetStorageBucket implements the interface pbs.StorageBucketServiceServer.
func (s Service) GetStorageBucket(ctx context.Context, req *pbs.GetStorageBucketRequest) (*pbs.GetStorageBucketResponse, error) {
	if err := handlers.ValidateGetRequest(handlers.NoopValidatorFn, req, globals.PluginStorageBucketPrefix); err != nil {
		return nil, err
	}
	authResults := s.authResult(ctx, req.GetId(), action.Read, false)
	if authResults.Error != nil {
		return nil, authResults.Error
	}
	sb, err := s.lookup(ctx, req.GetId())
	if err != nil {
		return nil, err
	}
	item, err := s.output(ctx, authResults, sb)
	if err != nil {
		return nil, err
	}
	return &pbs.GetStorageBucketResponse{Item: item}, nil
}

// CreateStorageBucket implements the interface pbs.StorageBucketServiceServer.
// The caller is authorized in the scope, and the scope and plugin are checked,
// before the plugin is called.
func (s Service) CreateStorageBucket(ctx context.Context, req *pbs.CreateStorageBucketRequest) (*pbs.CreateStorageBucketResponse, error) {
	const op = "storage_buckets.(Service).CreateStorageBucket"
	if err := validateCreateRequest(req); err != nil {
		return nil, err
	}
	authResults := s.authResult(ctx, req.GetItem().GetScopeId(), action.Create, false)
	if authResults.Error != nil {
		return nil, authResults.Error
	}
	if t := authResults.Scope.GetType(); t != scope.Global.String() && t != scope.Org.String() {
		return nil, handlers.InvalidArgumentErrorf("Error in provided request.",
			map[string]string{globals.ScopeIdField: "Storage buckets can only be created in the global scope or an org."})
	}
	item := req.GetItem()
	pluginId, err := s.storagePluginId(ctx, item.GetPluginId(), req.GetPluginName())
	if err != nil {
		return nil, err
	}
	attrs, err := proto.Marshal(item.GetAttributes())
	if err != nil {
		return nil, errors.New(ctx, errors.Encode, op, "unable to encode attributes")
	}
	repo, err := s.repoFn()
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	created, err := repo.CreateStorageBucket(ctx, &storageplugin.StorageBucket{
		StorageBucket: &store.StorageBucket{
			ScopeId:      authResults.Scope.GetId(),
			PluginId:     pluginId,
			Name:         item.GetName().GetValue(),
			Description:  item.GetDescription().GetValue(),
			BucketName:   item.GetBucketName(),
			BucketPrefix: item.GetBucketPrefix(),
			WorkerFilter: item.GetWorkerFilter(),
			Attributes:   attrs,
		},
		Secrets: item.GetSecrets(),
	}, s.storagePlugins)
	if err != nil {
		return nil, repoError(ctx, op, err, "unable to create storage bucket")
	}
	// Read back the times and version the database set.
	sb, err := s.lookup(ctx, created.GetPublicId())
	if err != nil {
		return nil, err
	}
	out, err := s.output(ctx, authResults, sb)
	if err != nil {
		return nil, err
	}
	return &pbs.CreateStorageBucketResponse{Item: out, Uri: fmt.Sprintf("storage-buckets/%s", sb.GetPublicId())}, nil
}

// UpdateStorageBucket implements the interface pbs.StorageBucketServiceServer.
func (s Service) UpdateStorageBucket(ctx context.Context, req *pbs.UpdateStorageBucketRequest) (*pbs.UpdateStorageBucketResponse, error) {
	const op = "storage_buckets.(Service).UpdateStorageBucket"
	mask, err := validateUpdateRequest(req)
	if err != nil {
		return nil, err
	}
	authResults := s.authResult(ctx, req.GetId(), action.Update, false)
	if authResults.Error != nil {
		return nil, authResults.Error
	}
	item := req.GetItem()
	var attrs []byte
	if item.GetAttributes() != nil {
		if attrs, err = proto.Marshal(item.GetAttributes()); err != nil {
			return nil, errors.New(ctx, errors.Encode, op, "unable to encode attributes")
		}
	}
	repo, err := s.repoFn()
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	updated, err := repo.UpdateStorageBucket(ctx, &storageplugin.StorageBucket{
		StorageBucket: &store.StorageBucket{
			PublicId:     req.GetId(),
			Name:         item.GetName().GetValue(),
			Description:  item.GetDescription().GetValue(),
			WorkerFilter: item.GetWorkerFilter(),
			Attributes:   attrs,
		},
		Secrets: item.GetSecrets(),
	}, item.GetVersion(), mask, s.storagePlugins)
	if err != nil {
		if errors.Match(errors.T(errors.VersionMismatch), err) {
			return nil, handlers.NotFoundErrorf("Storage bucket %q doesn't exist or incorrect version provided.", req.GetId())
		}
		return nil, repoError(ctx, op, err, "unable to update storage bucket")
	}
	out, err := s.output(ctx, authResults, updated)
	if err != nil {
		return nil, err
	}
	return &pbs.UpdateStorageBucketResponse{Item: out}, nil
}

// DeleteStorageBucket implements the interface pbs.StorageBucketServiceServer.
func (s Service) DeleteStorageBucket(ctx context.Context, req *pbs.DeleteStorageBucketRequest) (*pbs.DeleteStorageBucketResponse, error) {
	const op = "storage_buckets.(Service).DeleteStorageBucket"
	if err := handlers.ValidateDeleteRequest(handlers.NoopValidatorFn, req, globals.PluginStorageBucketPrefix); err != nil {
		return nil, err
	}
	authResults := s.authResult(ctx, req.GetId(), action.Delete, false)
	if authResults.Error != nil {
		return nil, authResults.Error
	}
	repo, err := s.repoFn()
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if err := repo.DeleteStorageBucket(ctx, req.GetId(), s.storagePlugins); err != nil {
		return nil, repoError(ctx, op, err, "unable to delete storage bucket")
	}
	return nil, nil
}

// repoError answers a request the repository refused, such as one the plugin
// refused, with a 400. The repository's messages are fixed text.
func repoError(ctx context.Context, op errors.Op, err error, msg string) error {
	var e *errors.Err
	if !errors.Match(errors.T(errors.InvalidParameter), err) || !errors.As(err, &e) {
		return errors.Wrap(ctx, err, op, errors.WithMsg(msg))
	}
	for {
		var inner *errors.Err
		if !errors.As(e.Wrapped, &inner) {
			return handlers.InvalidArgumentErrorf(fmt.Sprintf("Unable to complete the request: %s.", e.Msg), nil)
		}
		e = inner
	}
}

// storagePluginId resolves the plugin of a create request. Only a storage
// plugin the controller can call is accepted.
func (s Service) storagePluginId(ctx context.Context, id, name string) (string, error) {
	const op = "storage_buckets.(Service).storagePluginId"
	if id == "" {
		repo, err := s.pluginRepoFn()
		if err != nil {
			return "", errors.Wrap(ctx, err, op)
		}
		plg, err := repo.LookupPluginByName(ctx, name)
		if err != nil {
			return "", errors.Wrap(ctx, err, op)
		}
		if plg != nil {
			id = plg.GetPublicId()
		}
	}
	if _, ok := s.storagePlugins[id]; !ok {
		return "", handlers.InvalidArgumentErrorf("Error in provided request.",
			map[string]string{globals.PluginIdField: "This is not a storage plugin the controller can use."})
	}
	return id, nil
}

func (s Service) pluginInfo(ctx context.Context, id string) (*plugins.PluginInfo, error) {
	const op = "storage_buckets.(Service).pluginInfo"
	repo, err := s.pluginRepoFn()
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	plg, err := repo.LookupPlugin(ctx, id)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if plg == nil {
		return nil, nil
	}
	return &plugins.PluginInfo{Id: plg.GetPublicId(), Name: plg.GetName(), Description: plg.GetDescription()}, nil
}

func (s Service) lookup(ctx context.Context, id string) (*storageplugin.StorageBucket, error) {
	const op = "storage_buckets.(Service).lookup"
	repo, err := s.repoFn()
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	sb, err := repo.LookupStorageBucket(ctx, id)
	if err != nil {
		if errors.IsNotFoundError(err) {
			return nil, handlers.NotFoundErrorf("Storage bucket %q doesn't exist.", id)
		}
		return nil, errors.Wrap(ctx, err, op)
	}
	return sb, nil
}

// output is the response item for a single bucket the caller was authorized
// for.
func (s Service) output(ctx context.Context, authResults auth.VerifyResults, sb *storageplugin.StorageBucket) (*pb.StorageBucket, error) {
	const op = "storage_buckets.(Service).output"
	outputFields, ok := requests.OutputFields(ctx)
	if !ok {
		return nil, errors.New(ctx, errors.Internal, op, "no request context found")
	}
	plg, err := s.pluginInfo(ctx, sb.GetPluginId())
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	actions := authResults.FetchActionSetForId(ctx, sb.GetPublicId(), IdActions).Strings()
	return toProto(ctx, sb, outputFields, authResults.Scope, plg, actions)
}

func (s Service) authResult(ctx context.Context, id string, a action.Type, isRecursive bool) auth.VerifyResults {
	res := auth.VerifyResults{}
	var parentId string
	opts := []auth.Option{auth.WithAction(a), auth.WithRecursive(isRecursive)}
	switch a {
	case action.List, action.Create:
		parentId = id
		iamRepo, err := s.iamRepoFn()
		if err != nil {
			res.Error = err
			return res
		}
		scp, err := iamRepo.LookupScope(ctx, parentId)
		if err != nil {
			res.Error = err
			return res
		}
		if scp == nil {
			res.Error = handlers.NotFoundError()
			return res
		}
	default:
		sb, err := s.lookup(ctx, id)
		if err != nil {
			res.Error = err
			return res
		}
		parentId = sb.GetScopeId()
		opts = append(opts, auth.WithId(id))
	}
	opts = append(opts, auth.WithScopeId(parentId))
	return auth.Verify(ctx, resource.StorageBucket, opts...)
}

// toProto never sets the secrets.
func toProto(ctx context.Context, in *storageplugin.StorageBucket, outputFields *perms.OutputFields, scopeInfo *scopes.ScopeInfo, plg *plugins.PluginInfo, authorizedActions []string) (*pb.StorageBucket, error) {
	const op = "storage_buckets.toProto"
	if outputFields == nil {
		return nil, handlers.ApiErrorWithCodeAndMessage(codes.Internal, "output fields not found when building storage bucket proto")
	}
	out := pb.StorageBucket{}
	if outputFields.Has(globals.IdField) {
		out.Id = in.GetPublicId()
	}
	if outputFields.Has(globals.ScopeIdField) {
		out.ScopeId = in.GetScopeId()
	}
	if outputFields.Has(globals.ScopeField) {
		out.Scope = scopeInfo
	}
	if outputFields.Has(globals.TypeField) {
		out.Type = pluginSubtype
	}
	if outputFields.Has(globals.PluginIdField) {
		out.PluginId = in.GetPluginId()
	}
	if outputFields.Has(globals.PluginField) {
		out.Plugin = plg
	}
	if outputFields.Has(globals.NameField) && in.GetName() != "" {
		out.Name = wrapperspb.String(in.GetName())
	}
	if outputFields.Has(globals.DescriptionField) && in.GetDescription() != "" {
		out.Description = wrapperspb.String(in.GetDescription())
	}
	if outputFields.Has("bucket_name") {
		out.BucketName = in.GetBucketName()
	}
	if outputFields.Has("bucket_prefix") {
		out.BucketPrefix = in.GetBucketPrefix()
	}
	if outputFields.Has(globals.WorkerFilterField) {
		out.WorkerFilter = in.GetWorkerFilter()
	}
	if outputFields.Has(globals.CreatedTimeField) {
		out.CreatedTime = in.GetCreateTime().GetTimestamp()
	}
	if outputFields.Has(globals.UpdatedTimeField) {
		out.UpdatedTime = in.GetUpdateTime().GetTimestamp()
	}
	if outputFields.Has(globals.VersionField) {
		out.Version = in.GetVersion()
	}
	if outputFields.Has(globals.SecretsHmacField) {
		out.SecretsHmac = base58.Encode(in.GetSecretsHmac())
	}
	if outputFields.Has(globals.AuthorizedActionsField) {
		out.AuthorizedActions = authorizedActions
	}
	if outputFields.Has(globals.AttributesField) {
		attrs := &structpb.Struct{}
		if err := proto.Unmarshal(in.GetAttributes(), attrs); err != nil {
			return nil, errors.New(ctx, errors.Decode, op, "stored attributes are invalid")
		}
		if len(attrs.GetFields()) > 0 {
			out.Attributes = attrs
		}
	}
	return &out, nil
}

func validateListRequest(ctx context.Context, req *pbs.ListStorageBucketsRequest) error {
	badFields := map[string]string{}
	if !validScopeId(req.GetScopeId()) {
		badFields[globals.ScopeIdField] = "This field must be 'global' or a valid org scope ID."
	}
	if _, err := handlers.NewFilter(ctx, req.GetFilter()); err != nil {
		badFields[globals.FilterField] = fmt.Sprintf("This field could not be parsed. %v", err)
	}
	if len(badFields) > 0 {
		return handlers.InvalidArgumentErrorf("Improperly formatted identifier.", badFields)
	}
	return nil
}

func validScopeId(id string) bool {
	return id == scope.Global.String() || handlers.ValidId(handlers.Id(id), scope.Org.Prefix())
}

func validateCreateRequest(req *pbs.CreateStorageBucketRequest) error {
	item := req.GetItem()
	if item == nil {
		return handlers.InvalidArgumentErrorf("Error in provided request.", map[string]string{"item": "This field is required."})
	}
	return handlers.ValidateCreateRequest(item, func() map[string]string {
		badFields := map[string]string{}
		if !validScopeId(item.GetScopeId()) {
			badFields[globals.ScopeIdField] = "This field must be 'global' or a valid org scope ID."
		}
		if item.GetPluginId() == "" && req.GetPluginName() == "" {
			badFields[globals.PluginIdField] = "This field or plugin_name is required."
		}
		if item.GetType() != "" && item.GetType() != pluginSubtype {
			badFields[globals.TypeField] = "The only supported type is 'plugin'."
		}
		if strings.TrimSpace(item.GetBucketName()) == "" {
			badFields["bucket_name"] = "This field is required."
		}
		if strings.TrimSpace(item.GetWorkerFilter()) == "" {
			badFields[globals.WorkerFilterField] = "This field is required."
		}
		if item.GetSecretsHmac() != "" {
			badFields[globals.SecretsHmacField] = "This is a read only field."
		}
		if item.GetStorageBucketCredentialId() != "" {
			badFields["storage_bucket_credential_id"] = "Credential resources are not supported."
		}
		checkSecrets(item.GetSecrets(), badFields)
		checkAttributes(item.GetAttributes(), badFields)
		return badFields
	})
}

// validateUpdateRequest returns the repository field mask. A path it does not
// know is refused.
func validateUpdateRequest(req *pbs.UpdateStorageBucketRequest) ([]string, error) {
	item := req.GetItem()
	if item == nil {
		return nil, handlers.InvalidArgumentErrorf("Error in provided request.", map[string]string{"item": "This field is required."})
	}
	var mask []string
	seen := map[string]bool{}
	err := handlers.ValidateUpdateRequest(req, item, func() map[string]string {
		badFields := map[string]string{}
		for _, paths := range req.GetUpdateMask().GetPaths() {
			for _, path := range strings.Split(paths, ",") {
				path = strings.TrimSpace(path)
				top, _, _ := strings.Cut(path, ".")
				var field string
				switch top {
				case globals.NameField:
					field = "Name"
				case globals.DescriptionField:
					field = "Description"
				case globals.WorkerFilterField, "workerFilter":
					field = "WorkerFilter"
				case globals.AttributesField:
					field = "Attributes"
				case "secrets":
					field = "Secrets"
				case globals.VersionField:
					continue
				default:
					badFields["update_mask"] = "The mask names a field that can not be updated."
					continue
				}
				if !seen[field] {
					seen[field] = true
					mask = append(mask, field)
				}
			}
		}
		if len(mask) == 0 {
			badFields["update_mask"] = "No valid fields provided in the update mask."
		}
		if seen["Secrets"] {
			checkSecrets(item.GetSecrets(), badFields)
		}
		checkAttributes(item.GetAttributes(), badFields)
		return badFields
	}, globals.PluginStorageBucketPrefix)
	if err != nil {
		return nil, err
	}
	return mask, nil
}

// checkSecrets requires a static key pair. With anything less a plugin may fall
// back to the controller's own cloud identity.
func checkSecrets(secrets *structpb.Struct, badFields map[string]string) {
	for _, k := range []string{accessKeyIdKey, secretAccessKeyKey} {
		if secrets.GetFields()[k].GetStringValue() == "" {
			badFields["secrets."+k] = "This field is required: only static credentials are supported."
		}
	}
}

// checkAttributes refuses role_arn, which makes a plugin take on a role.
func checkAttributes(attrs *structpb.Struct, badFields map[string]string) {
	v, ok := attrs.GetFields()[roleArnKey]
	if !ok {
		return
	}
	if _, null := v.GetKind().(*structpb.Value_NullValue); !null {
		badFields["attributes."+roleArnKey] = "Dynamic credentials are not supported."
	}
}
