// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aliases_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/aliases"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/alias/target"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/aliases"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/types/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/protobuf/field_mask"
)

func TestInvalidValueIsABadRequest(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrap := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrap)
	iamRepo := iam.TestRepo(t, conn, wrap)
	s, err := aliases.NewService(ctx,
		func() (*target.Repository, error) { return target.NewRepository(ctx, rw, rw, kmsCache) },
		func() (*iam.Repository, error) { return iamRepo, nil },
		1000)
	require.NoError(t, err)
	existing := target.TestAlias(t, rw, "existing")
	requestCtx := auth.DisabledAuthTestContext(func() (*iam.Repository, error) { return iamRepo, nil }, scope.Global.String())

	assertBadValue := func(t *testing.T, err error, problem string) {
		t.Helper()
		var apiErr *handlers.ApiError
		require.True(t, errors.As(err, &apiErr), "got %v", err)
		assert.EqualValues(t, http.StatusBadRequest, apiErr.Status)
		fields := apiErr.Inner.GetDetails().GetRequestFields()
		require.Len(t, fields, 1)
		assert.Equal(t, globals.ValueField, fields[0].GetName())
		assert.Contains(t, fields[0].GetDescription(), problem)
		assert.NotContains(t, fields[0].GetDescription(), "wt_")
	}

	for value, problem := range map[string]string{
		"prod_db": "contains invalid characters",
		"prod.42": "made only of numbers",
	} {
		t.Run(value, func(t *testing.T) {
			_, err := s.CreateAlias(requestCtx, &pbs.CreateAliasRequest{Item: &pb.Alias{
				Type:    "target",
				ScopeId: scope.Global.String(),
				Value:   value,
			}})
			assertBadValue(t, err, problem)

			_, err = s.UpdateAlias(requestCtx, &pbs.UpdateAliasRequest{
				Id:         existing.GetPublicId(),
				UpdateMask: &field_mask.FieldMask{Paths: []string{globals.ValueField}},
				Item:       &pb.Alias{Value: value, Version: 1},
			})
			assertBadValue(t, err, problem)
		})
	}
}
