// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package alicloudecs

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/auth"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/auth/credentials"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/sts"
)

const stsEndpoint = "sts.aliyuncs.com"

// transport carries the guarded requests. Tests replace it with a fake.
var transport = http.DefaultTransport

// guard refuses any request that is not HTTPS to Alibaba Cloud, whatever the
// SDK resolved, refuses redirects and ends requests with the plugin call.
type guard struct {
	ctx  context.Context
	next http.RoundTripper
}

func (g guard) RoundTrip(r *http.Request) (*http.Response, error) {
	host := r.URL.Hostname()
	inside := strings.HasSuffix(host, ".aliyuncs.com") || strings.HasSuffix(host, ".aliyuncs.com.cn")
	if r.URL.Scheme != "https" || !inside {
		return nil, errors.New("refused a request outside Alibaba Cloud")
	}
	res, err := g.next.RoundTrip(r.WithContext(g.ctx))
	if err == nil && res.StatusCode >= 300 && res.StatusCode < 400 {
		// The SDK's client would follow it.
		res.Body.Close()
		return nil, errors.New("refused a redirect")
	}
	return res, err
}

// config gives the SDK the guard. The SDK's own default is plain HTTP, and it
// only changes TLS settings of a bare *http.Transport.
func config(ctx context.Context) *sdk.Config {
	c := sdk.NewConfig().WithScheme("HTTPS")
	c.Transport = guard{ctx: ctx, next: transport}
	return c
}

// sdkDebug reports whether the SDK would print requests and responses, which
// hold credentials, to standard output.
func sdkDebug() bool {
	return slices.Contains(strings.Split(os.Getenv("DEBUG"), ","), "sdk")
}

// assumeRole swaps the catalog's key for credentials of its role.
func assumeRole(ctx context.Context, s settings) (auth.Credential, error) {
	c, err := sts.NewClientWithOptions(s.region, config(ctx), credentials.NewAccessKeyCredential(s.keyId, s.secret))
	if err != nil {
		return nil, err
	}
	res, err := c.AssumeRole(assumeRoleRequest(s))
	if err != nil {
		return nil, err
	}
	t := res.Credentials
	if t.AccessKeyId == "" || t.AccessKeySecret == "" || t.SecurityToken == "" {
		return nil, errors.New("no role credentials")
	}
	return credentials.NewStsTokenCredential(t.AccessKeyId, t.AccessKeySecret, t.SecurityToken), nil
}

func assumeRoleRequest(s settings) *sts.AssumeRoleRequest {
	r := sts.CreateAssumeRoleRequest()
	r.Scheme = requests.HTTPS
	r.Domain = stsEndpoint
	r.RoleArn = s.roleArn
	r.RoleSessionName = "hadd-" + s.projectId
	r.ExternalId = s.externalId
	return r
}

// newClient makes the ECS client from the catalog's own key only: no config
// file, environment credential or instance role is used.
func newClient(ctx context.Context, s settings) (API, error) {
	if sdkDebug() {
		return nil, errors.New("unset DEBUG=sdk")
	}
	var cred auth.Credential = credentials.NewAccessKeyCredential(s.keyId, s.secret)
	if s.roleArn != "" {
		var err error
		if cred, err = assumeRole(ctx, s); err != nil {
			return nil, err
		}
	}
	return ecs.NewClientWithOptions(s.region, config(ctx), cred)
}
