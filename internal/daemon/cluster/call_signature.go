// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	nodee "github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

// A worker signs its calls with its node key, so that the controller can tell
// which worker a call came from when another worker relays it.

const (
	// callSignatureHeader is the gRPC metadata key of a call's signature.
	callSignatureHeader = "hadd-worker-call-bin"
	// relayedCallHeader is the gRPC metadata key that a worker sets on every
	// call that it passes on for a downstream worker.
	relayedCallHeader   = "hadd-worker-relayed"
	callSignatureDomain = "hadd-worker-call-v1"

	// CallSignatureMaxSkew is how far the time of a signature may be from the
	// time of the controller.
	CallSignatureMaxSkew = 5 * time.Minute
)

// signedServices are the services whose calls name the worker they come from.
var signedServices = []string{
	"/controller.servers.services.v1.SessionService/",
	"/controller.servers.services.v1.ServerCoordinationService/",
}

type callSignature struct {
	KeyId     string `json:"k"`
	Time      int64  `json:"t"`
	Signature []byte `json:"s"`
}

func callSignatureMessage(method string, unixTime int64, req proto.Message) ([]byte, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(b)
	return fmt.Appendf(nil, "%s\x00%s\x00%d\x00%x", callSignatureDomain, method, unixTime, digest), nil
}

func signCall(ctx context.Context, creds *types.NodeCredentials, method string, req proto.Message) (string, error) {
	if creds == nil {
		return "", errors.New("no node credentials")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(creds.CertificatePrivateKeyPkcs8)
	if err != nil {
		return "", errors.New("unable to parse the node private key")
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return "", errors.New("the node private key is not an ed25519 key")
	}
	keyId, err := nodee.KeyIdFromPkix(creds.CertificatePublicKeyPkix)
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	msg, err := callSignatureMessage(method, now, req)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(callSignature{KeyId: keyId, Time: now, Signature: ed25519.Sign(key, msg)})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// SignWorkerCalls returns the interceptor of a worker's connection to its
// upstream. It signs the worker's own calls with the current node credentials.
// A call that the worker relays for a downstream worker is marked as relayed,
// keeps the signature it came with and is never signed by the relaying worker.
//
// When the call can not be signed it is sent as it is, and onError is told why.
// The controller then accepts it only from the worker it names.
func SignWorkerCalls(
	load func(context.Context) (*types.NodeCredentials, error),
	onError func(context.Context, error),
) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		msg, ok := req.(proto.Message)
		if !ok || !isSignedMethod(method) {
			return invoker(ctx, method, req, reply, cc, opts...)
		}
		if incoming, relayed := metadata.FromIncomingContext(ctx); relayed {
			ctx = metadata.AppendToOutgoingContext(ctx, relayedCallHeader, "1")
			for _, v := range incoming.Get(callSignatureHeader) {
				ctx = metadata.AppendToOutgoingContext(ctx, callSignatureHeader, v)
			}
			return invoker(ctx, method, req, reply, cc, opts...)
		}
		creds, err := load(ctx)
		var sig string
		if err == nil {
			sig, err = signCall(ctx, creds, method, msg)
		}
		if err != nil {
			onError(ctx, err)
		} else {
			ctx = metadata.AppendToOutgoingContext(ctx, callSignatureHeader, sig)
		}
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

// IsRelayedCall reports whether a worker passed the call in ctx on for another
// worker. The connection that carries such a call says nothing about the worker
// it came from.
func IsRelayedCall(ctx context.Context) bool {
	md, ok := metadata.FromIncomingContext(ctx)
	return ok && len(md.Get(relayedCallHeader)) > 0
}

func isSignedMethod(method string) bool {
	for _, s := range signedServices {
		if strings.HasPrefix(method, s) {
			return true
		}
	}
	return false
}

// CallSignerKeyId returns the key id of the worker whose signature the call in
// ctx carries. loadKey returns the public key of a key id that the controller
// has authorized.
func CallSignerKeyId(
	ctx context.Context,
	method string,
	req proto.Message,
	loadKey func(ctx context.Context, keyId string) ([]byte, error),
) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", errors.New("the call is not signed")
	}
	values := md.Get(callSignatureHeader)
	if len(values) != 1 {
		return "", errors.New("the call is not signed")
	}
	var sig callSignature
	if err := json.Unmarshal([]byte(values[0]), &sig); err != nil || sig.KeyId == "" {
		return "", errors.New("the call signature is malformed")
	}
	if d := time.Since(time.Unix(sig.Time, 0)); d > CallSignatureMaxSkew || d < -CallSignatureMaxSkew {
		return "", errors.New("the time of the call signature is too far from the controller's")
	}
	pkix, err := loadKey(ctx, sig.KeyId)
	if err != nil {
		return "", fmt.Errorf("unable to load the signer's key: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(pkix)
	if err != nil {
		return "", errors.New("unable to parse the signer's key")
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return "", errors.New("the signer's key is not an ed25519 key")
	}
	msg, err := callSignatureMessage(method, sig.Time, req)
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(pub, msg, sig.Signature) {
		return "", errors.New("the call signature does not verify")
	}
	return sig.KeyId, nil
}
