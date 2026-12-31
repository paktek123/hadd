// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package database serves the API of postgres, mysql, mongodb, redis and mssql
// targets. Importing it
// lets the API create them.
package database

import (
	"context"
	"math"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/targets"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targetmongodb "github.com/paktek123/hadd/internal/target/mongodb"
	mongodbStore "github.com/paktek123/hadd/internal/target/mongodb/store"
	targetmssql "github.com/paktek123/hadd/internal/target/mssql"
	mssqlStore "github.com/paktek123/hadd/internal/target/mssql/store"
	targetmysql "github.com/paktek123/hadd/internal/target/mysql"
	mysqlStore "github.com/paktek123/hadd/internal/target/mysql/store"
	targetpostgres "github.com/paktek123/hadd/internal/target/postgres"
	postgresStore "github.com/paktek123/hadd/internal/target/postgres/store"
	targetredis "github.com/paktek123/hadd/internal/target/redis"
	redisStore "github.com/paktek123/hadd/internal/target/redis/store"
	"github.com/paktek123/hadd/internal/target/store"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	defaultPortField       = "attributes.default_port"
	defaultClientPortField = "attributes.default_client_port"
	caCertificateField     = "attributes.ca_certificate"
	tlsServerNameField     = "attributes.tls_server_name"

	// The messages never repeat the value: a pasted private key must not come
	// back in an error.
	invalidCACertificate = "This must be one or more PEM encoded CA certificates and no private key."
	invalidTLSServerName = "This must be a DNS name."

	defaultPostgresPort = 5432
	defaultMysqlPort    = 3306
	defaultMongodbPort  = 27017
	defaultRedisPort    = 6379
	defaultMssqlPort    = 1433
)

// attributeValues is what the attribute messages of these types have.
type attributeValues interface {
	proto.Message
	GetDefaultPort() *wrapperspb.UInt32Value
	GetDefaultClientPort() *wrapperspb.UInt32Value
	GetCaCertificate() *wrapperspb.StringValue
	GetTlsServerName() *wrapperspb.StringValue
}

type attribute struct {
	attributeValues
	// port is the server's usual port.
	port uint32
}

func (a *attribute) Options() []target.Option {
	port := a.GetDefaultPort().GetValue()
	if port == 0 {
		port = a.port
	}
	opts := []target.Option{target.WithDefaultPort(port)}
	if v := a.GetDefaultClientPort().GetValue(); v != 0 {
		opts = append(opts, target.WithDefaultClientPort(v))
	}
	if v := a.GetCaCertificate().GetValue(); v != "" {
		opts = append(opts, target.WithCaCertificate(v))
	}
	if v := a.GetTlsServerName().GetValue(); v != "" {
		opts = append(opts, target.WithTlsServerName(v))
	}
	return opts
}

func (a *attribute) Vet() map[string]string {
	badFields := map[string]string{}
	vetPort(badFields, defaultPortField, a.GetDefaultPort())
	vetPort(badFields, defaultClientPortField, a.GetDefaultClientPort())
	a.vetTLSTrust(badFields)
	return badFields
}

// VetForUpdate checks the fields named in the mask; the update ignores the
// others.
func (a *attribute) VetForUpdate(p []string) map[string]string {
	badFields := map[string]string{}
	if handlers.MaskContains(p, defaultPortField) {
		if a.GetDefaultPort() == nil {
			badFields[defaultPortField] = "This field is required."
		}
		vetPort(badFields, defaultPortField, a.GetDefaultPort())
	}
	if handlers.MaskContains(p, defaultClientPortField) {
		vetPort(badFields, defaultClientPortField, a.GetDefaultClientPort())
	}
	// A trust field named in the mask with no value clears it.
	if handlers.MaskContains(p, caCertificateField) || handlers.MaskContains(p, tlsServerNameField) {
		a.vetTLSTrust(badFields)
	}
	return badFields
}

func vetPort(badFields map[string]string, field string, port *wrapperspb.UInt32Value) {
	switch {
	case port == nil:
	case port.GetValue() == 0:
		badFields[field] = "This field cannot be set to zero."
	case port.GetValue() > math.MaxUint16:
		badFields[field] = "Value is greater than maximum port number."
	}
}

// vetTLSTrust checks each value on its own with the domain validation, which
// is the same for every type.
func (a *attribute) vetTLSTrust(badFields map[string]string) {
	ctx := context.Background()
	scratch := &targetpostgres.Target{Target: &postgresStore.Target{}}
	if err := scratch.SetTLSTrust(ctx, a.GetCaCertificate().GetValue(), ""); err != nil {
		badFields[caCertificateField] = invalidCACertificate
	}
	if err := scratch.SetTLSTrust(ctx, "", a.GetTlsServerName().GetValue()); err != nil {
		badFields[tlsServerNameField] = invalidTLSServerName
	}
}

func newPostgresAttribute(m any) targets.Attributes {
	v := &pb.PostgresTargetAttributes{}
	if a, ok := m.(*pb.Target_PostgresTargetAttributes); ok && a.PostgresTargetAttributes != nil {
		v = a.PostgresTargetAttributes
	}
	return &attribute{attributeValues: v, port: defaultPostgresPort}
}

func newMysqlAttribute(m any) targets.Attributes {
	v := &pb.MysqlTargetAttributes{}
	if a, ok := m.(*pb.Target_MysqlTargetAttributes); ok && a.MysqlTargetAttributes != nil {
		v = a.MysqlTargetAttributes
	}
	return &attribute{attributeValues: v, port: defaultMysqlPort}
}

func newMongodbAttribute(m any) targets.Attributes {
	v := &pb.MongodbTargetAttributes{}
	if a, ok := m.(*pb.Target_MongodbTargetAttributes); ok && a.MongodbTargetAttributes != nil {
		v = a.MongodbTargetAttributes
	}
	return &attribute{attributeValues: v, port: defaultMongodbPort}
}

func newMssqlAttribute(m any) targets.Attributes {
	v := &pb.MssqlTargetAttributes{}
	if a, ok := m.(*pb.Target_MssqlTargetAttributes); ok && a.MssqlTargetAttributes != nil {
		v = a.MssqlTargetAttributes
	}
	return &attribute{attributeValues: v, port: defaultMssqlPort}
}

// storedTrust is implemented by every database target type.
type storedTrust interface {
	GetCaCertificate() string
	GetTlsServerName() string
}

// stored returns the attribute values of a stored target.
func stored(t target.Target) (port, clientPort *wrapperspb.UInt32Value, ca, serverName *wrapperspb.StringValue) {
	if t.GetDefaultPort() > 0 {
		port = wrapperspb.UInt32(t.GetDefaultPort())
	}
	if t.GetDefaultClientPort() > 0 {
		clientPort = wrapperspb.UInt32(t.GetDefaultClientPort())
	}
	if tt, ok := t.(storedTrust); ok {
		if v := tt.GetCaCertificate(); v != "" {
			ca = wrapperspb.String(v)
		}
		if v := tt.GetTlsServerName(); v != "" {
			serverName = wrapperspb.String(v)
		}
	}
	return port, clientPort, ca, serverName
}

func setPostgresAttributes(t target.Target, out *pb.Target) error {
	if t == nil {
		return nil
	}
	a := &pb.PostgresTargetAttributes{}
	a.DefaultPort, a.DefaultClientPort, a.CaCertificate, a.TlsServerName = stored(t)
	out.Attrs = &pb.Target_PostgresTargetAttributes{PostgresTargetAttributes: a}
	return nil
}

func setMysqlAttributes(t target.Target, out *pb.Target) error {
	if t == nil {
		return nil
	}
	a := &pb.MysqlTargetAttributes{}
	a.DefaultPort, a.DefaultClientPort, a.CaCertificate, a.TlsServerName = stored(t)
	out.Attrs = &pb.Target_MysqlTargetAttributes{MysqlTargetAttributes: a}
	return nil
}

func setMongodbAttributes(t target.Target, out *pb.Target) error {
	if t == nil {
		return nil
	}
	a := &pb.MongodbTargetAttributes{}
	a.DefaultPort, a.DefaultClientPort, a.CaCertificate, a.TlsServerName = stored(t)
	out.Attrs = &pb.Target_MongodbTargetAttributes{MongodbTargetAttributes: a}
	return nil
}

func newRedisAttribute(m any) targets.Attributes {
	v := &pb.RedisTargetAttributes{}
	if a, ok := m.(*pb.Target_RedisTargetAttributes); ok && a.RedisTargetAttributes != nil {
		v = a.RedisTargetAttributes
	}
	return &attribute{attributeValues: v, port: defaultRedisPort}
}

func setRedisAttributes(t target.Target, out *pb.Target) error {
	if t == nil {
		return nil
	}
	a := &pb.RedisTargetAttributes{}
	a.DefaultPort, a.DefaultClientPort, a.CaCertificate, a.TlsServerName = stored(t)
	out.Attrs = &pb.Target_RedisTargetAttributes{RedisTargetAttributes: a}
	return nil
}

func setMssqlAttributes(t target.Target, out *pb.Target) error {
	if t == nil {
		return nil
	}
	a := &pb.MssqlTargetAttributes{}
	a.DefaultPort, a.DefaultClientPort, a.CaCertificate, a.TlsServerName = stored(t)
	out.Attrs = &pb.Target_MssqlTargetAttributes{MssqlTargetAttributes: a}
	return nil
}

// noopSessionValidation: the settings of a database session are checked when a
// connection is authorized, against the session's own snapshot.
func noopSessionValidation(context.Context, *session.Session) error { return nil }

func maskManager(stored, attributes proto.Message) handlers.MaskManager {
	m, err := handlers.NewMaskManager(
		context.Background(),
		handlers.MaskDestination{stored, &store.TargetAddress{}},
		handlers.MaskSource{&pb.Target{}, attributes},
	)
	if err != nil {
		panic(err)
	}
	return m
}

func init() {
	targets.Register(targetpostgres.Subtype, maskManager(&postgresStore.Target{}, &pb.PostgresTargetAttributes{}),
		newPostgresAttribute, setPostgresAttributes, noopSessionValidation)
	targets.Register(targetmysql.Subtype, maskManager(&mysqlStore.Target{}, &pb.MysqlTargetAttributes{}),
		newMysqlAttribute, setMysqlAttributes, noopSessionValidation)
	targets.Register(targetmongodb.Subtype, maskManager(&mongodbStore.Target{}, &pb.MongodbTargetAttributes{}),
		newMongodbAttribute, setMongodbAttributes, noopSessionValidation)
	targets.Register(targetredis.Subtype, maskManager(&redisStore.Target{}, &pb.RedisTargetAttributes{}),
		newRedisAttribute, setRedisAttributes, noopSessionValidation)
	targets.Register(targetmssql.Subtype, maskManager(&mssqlStore.Target{}, &pb.MssqlTargetAttributes{}),
		newMssqlAttribute, setMssqlAttributes, noopSessionValidation)
}
