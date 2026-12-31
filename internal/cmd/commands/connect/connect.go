// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package connect

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api"
	apiproxy "github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/api/sessions"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/paktek123/hadd/internal/util"
	"github.com/posener/complete"
	"go.uber.org/atomic"
	exec "golang.org/x/sys/execabs"
)

type SessionInfo struct {
	Address          string                       `json:"address"`
	Port             int                          `json:"port"`
	Protocol         string                       `json:"protocol"`
	Expiration       time.Time                    `json:"expiration"`
	ConnectionLimit  int32                        `json:"connection_limit"`
	SessionId        string                       `json:"session_id"`
	Endpoint         string                       `json:"-"`
	Type             string                       `json:"-"`
	TargetId         string                       `json:"-"`
	HostId           string                       `json:"-"`
	CaCertificate    string                       `json:"-"`
	SshWorkerHostKey bool                         `json:"-"`
	TlsServerName    string                       `json:"-"`
	Credentials      []*targets.SessionCredential `json:"credentials,omitempty"`

	// Set for a session whose worker ends the client's TLS for kubectl.
	KubernetesWorkerTls bool   `json:"-"`
	Certificate         []byte `json:"-"`
	PrivateKey          []byte `json:"-"`
}

type ConnectionInfo struct {
	ConnectionsLeft int32 `json:"connections_left"`
}

type TerminationInfo struct {
	Reason string `json:"termination_reason"`
}

var (
	_ cli.Command             = (*Command)(nil)
	_ cli.CommandAutocomplete = (*Command)(nil)

	// rdpDefaultTimeout is the default inactivity timeout for boundary connect rdp
	// The default is zero (no timeout), however it is overridden for macOS clients only in connect_darwin.go
	rdpDefaultTimeout time.Duration = 0
)

type Command struct {
	*base.Command

	flagAuthzToken                    string
	flagListenAddr                    string
	flagListenPort                    int64
	flagTargetId                      string
	flagTargetName                    string
	flagHostId                        string
	flagExec                          string
	flagUsername                      string
	flagDbname                        string
	flagMongoDbAuthenticationDatabase string
	flagInactiveTimeout               time.Duration

	// HTTP
	httpFlags

	// Kube
	kubeFlags

	// Postgres
	postgresFlags

	// MySQL
	mysqlFlags

	// MongoDB
	mongoFlags

	// Cassandra
	cassandraFlags

	// Clickhouse
	clickhouseFlags
	// Mssql
	mssqlFlags

	// Redis
	redisFlags

	// RDP
	rdpFlags

	// SSH
	sshFlags

	Func string

	sessInfo SessionInfo
	// pinned is set for a session whose worker's host key ssh must verify.
	pinned *pinnedHostKeys

	execCmdReturnValue *atomic.Int32
	proxyCtx           context.Context
	proxyCancel        context.CancelFunc
	outputJsonErrors   bool

	cleanupFuncs []func() error
}

func (c *Command) Synopsis() string {
	switch c.Func {
	case "connect":
		return "Connect to a target through a Boundary worker"
	case "http":
		return httpSynopsis
	case "postgres":
		return postgresSynopsis
	case "mysql":
		return mysqlSynopsis
	case "mongo":
		return mongoSynopsis
	case "cassandra":
		return cassandraSynopsis
	case "redis":
		return redisSynopsis
	case "clickhouse":
		return clickhouseSynopsis
	case "mssql":
		return mssqlSynopsis
	case "rdp":
		return rdpSynopsis
	case "ssh":
		return sshSynopsis
	case "kube":
		return kubeSynopsis
	default:
		return ""
	}
}

func (c *Command) Help() string {
	switch c.Func {
	case "connect":
		return base.WrapForHelpText([]string{
			"Usage: hadd connect [options] [args]",
			"",
			`  This command performs a target authorization (or consumes an existing authorization token) and launches a proxied connection.`,
			"",
			"  Example:",
			"",
			`      $ hadd connect -target-id ttcp_1234567890`,
			"",
			"  The same, with a target alias as the first argument:",
			"",
			`      $ hadd connect prod-db`,
			"",
			"",
		}) + c.Flags().Help()

	default:
		return base.WrapForHelpText([]string{
			fmt.Sprintf("Usage: hadd connect %s [options] [args]", c.Func),
			"",
			fmt.Sprintf(`  This command performs a target authorization (or consumes an existing authorization token) and launches a proxied %s connection.`, c.Func),
			"",
			"  Example:",
			"",
			fmt.Sprintf(`      $ hadd connect %s -target-id ttcp_1234567890`, c.Func),
			"",
			"  The same, with a target alias as the first argument:",
			"",
			fmt.Sprintf(`      $ hadd connect %s prod-db`, c.Func),
			"",
			"",
		}) + c.Flags().Help()
	}
}

func (c *Command) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient | base.FlagSetOutputFormat)
	f := set.NewFlagSet("Connect Options")

	f.StringVar(&base.StringVar{
		Name:       "authz-token",
		Target:     &c.flagAuthzToken,
		EnvVar:     "HADD_CONNECT_AUTHZ_TOKEN",
		Completion: complete.PredictNothing,
		Usage:      `Only needed if -target-id is not set. The authorization string returned from the Boundary controller via an "authorize-session" action against a target. If set to "-", the command will attempt to read in the authorization string from standard input.`,
	})

	f.StringVar(&base.StringVar{
		Name:   "target-id",
		Target: &c.flagTargetId,
		Usage:  "The ID of the target to authorize against. Cannot be used with -authz-token.",
	})

	f.StringVar(&base.StringVar{
		Name:   "host-id",
		Target: &c.flagHostId,
		Usage:  "The ID of a specific host to connect to out of the hosts from the target's host sets. If not specified, one is chosen at random.",
	})

	f.StringVar(&base.StringVar{
		Name:       "exec",
		Target:     &c.flagExec,
		EnvVar:     "HADD_CONNECT_EXEC",
		Completion: complete.PredictAnything,
		Usage:      `If set, after connecting to the worker, the given binary will be executed. This should be a binary on your path, or an absolute path. If all command flags are followed by " -- " (space, two hyphens, space), then any arguments after that will be sent directly to the binary.`,
	})

	f.StringVar(&base.StringVar{
		Name:   "target-name",
		Target: &c.flagTargetName,
		Usage:  "Target name, if authorizing the session via scope parameters and target name.",
	})

	f.StringVar(&base.StringVar{
		Name:       "target-scope-id",
		Target:     &c.FlagScopeId,
		EnvVar:     "HADD_CONNECT_TARGET_SCOPE_ID",
		Completion: complete.PredictAnything,
		Usage:      "Target scope ID, if authorizing the session via scope parameters and target name. Mutually exclusive with -scope-name.",
	})

	f.StringVar(&base.StringVar{
		Name:       "target-scope-name",
		Target:     &c.FlagScopeName,
		EnvVar:     "HADD_CONNECT_TARGET_SCOPE_NAME",
		Completion: complete.PredictAnything,
		Usage:      "Target scope name, if authorizing the session via scope parameters and target name. Mutually exclusive with -scope-id.",
	})

	f.DurationVar(&base.DurationVar{
		Name:       "inactive-timeout",
		Target:     &c.flagInactiveTimeout,
		Completion: complete.PredictAnything,
		Usage:      "How long to wait between connections before closing the session. Increase this value if the proxy closes during long-running processes, or use -1 to disable the timeout.",
	})

	switch c.Func {
	case "connect":
		f.StringVar(&base.StringVar{
			Name:       "listen-addr",
			Target:     &c.flagListenAddr,
			EnvVar:     "HADD_CONNECT_LISTEN_ADDR",
			Completion: complete.PredictAnything,
			Usage:      `If set, the CLI will attempt to bind its listening address to the given value, which must be an IP address. If it cannot, the command will error. If not set, defaults to the most common IPv4 loopback address (127.0.0.1).`,
		})

		f.Int64Var(&base.Int64Var{
			Name:       "listen-port",
			Target:     &c.flagListenPort,
			EnvVar:     "HADD_CONNECT_LISTEN_PORT",
			Completion: complete.PredictAnything,
			Usage:      `If set, the CLI will attempt to bind its listening port to the given value. If it cannot, the command will error.`,
		})

	case "http":
		httpOptions(c, set)

	case "postgres":
		postgresOptions(c, set)

	case "mysql":
		mysqlOptions(c, set)

	case "mongo":
		mongoOptions(c, set)

	case "cassandra":
		cassandraOptions(c, set)

	case "redis":
		redisOptions(c, set)
	case "clickhouse":
		clickhouseOptions(c, set)
	case "mssql":
		mssqlOptions(c, set)

	case "rdp":
		rdpOptions(c, set)

	case "ssh":
		sshOptions(c, set)

	case "kube":
		kubeOptions(c, set)
	}

	return set
}

func (c *Command) AutocompleteArgs() complete.Predictor {
	return complete.PredictAnything
}

func (c *Command) AutocompleteFlags() complete.Flags {
	return c.Flags().Completions()
}

func (c *Command) Run(args []string) (retCode int) {
	var passthroughArgs []string
	for i, v := range args {
		if v == "--" {
			passthroughArgs = args[i+1:]
			args = args[:i]
			break // only consider the first instance of '--' in the args list
		}
	}

	f := c.Flags()

	var alias string
	alias, args = base.ExtractAliasFromArgs(args)

	if err := f.Parse(args); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}

	// Parsing stops at the first argument that is not a flag, so anything left
	// would be ignored along with every flag after it. Arguments for the client
	// go after "--".
	if len(f.Args()) > 0 {
		c.PrintCliError(errors.New("Unexpected argument; an alias must come first, and client arguments go after --"))
		return base.CommandUserError
	}

	if c.flagListenPort < 0 || c.flagListenPort > math.MaxUint16 {
		c.PrintCliError(errors.New("Invalid listen port supplied"))
		return base.CommandCliError
	}

	c.proxyCtx, c.proxyCancel = context.WithCancel(c.Context)
	defer c.proxyCancel()

	switch {
	case alias != "":
		// The alias must not silently win over another way of naming the
		// session.
		var typedScope bool
		f.Visit(func(fl *flag.Flag) {
			if fl.Name == "target-scope-id" || fl.Name == "target-scope-name" {
				typedScope = true
			}
		})
		if typedScope || c.flagTargetId != "" || c.flagTargetName != "" || c.flagAuthzToken != "" {
			c.PrintCliError(errors.New("Cannot specify a Target alias and also other lookup parameters"))
			return base.CommandUserError
		}
		c.flagTargetId = alias
		// A scope that was not typed came from the environment. Sending it
		// would turn alias resolution off on the controller.
		c.FlagScopeId, c.FlagScopeName = "", ""
	case c.flagAuthzToken != "":
		switch {
		case c.flagTargetId != "":
			c.PrintCliError(errors.New(`-target-id and -authz-token cannot both be specified`))
			return base.CommandUserError
		case c.flagTargetName != "":
			c.PrintCliError(errors.New(`-target-name and -authz-token cannot both be specified`))
			return base.CommandUserError
		}
	default:
		if c.flagTargetId == "" &&
			(c.flagTargetName == "" ||
				(c.FlagScopeId == "" && c.FlagScopeName == "")) {
			c.PrintCliError(errors.New("Target ID was not passed in, but no combination of target name and scope ID/name was passed in either"))
			return base.CommandUserError
		}
		if c.flagTargetId != "" &&
			(c.flagTargetName != "" || c.FlagScopeId != "" || c.FlagScopeName != "") {
			c.PrintCliError(errors.New("Cannot specify a target ID and also other lookup parameters"))
			return base.CommandUserError
		}
	}

	switch {
	case c.httpInBrowser():
		if err := c.checkHttpBrowserFlags(passthroughArgs); err != nil {
			c.PrintCliError(err)
			return base.CommandUserError
		}
	case c.flagExec == "":
		switch c.Func {
		case "http":
			c.flagExec = c.httpFlags.defaultExec()
		case "ssh":
			c.flagExec = c.sshFlags.defaultExec()
		case "postgres":
			c.flagExec = c.postgresFlags.defaultExec()
		case "mysql":
			c.flagExec = c.mysqlFlags.defaultExec()
		case "mongo":
			c.flagExec = c.mongoFlags.defaultExec()
		case "cassandra":
			c.flagExec = c.cassandraFlags.defaultExec()
		case "redis":
			c.flagExec = c.redisFlags.defaultExec()
		case "clickhouse":
			c.flagExec = c.clickhouseFlags.defaultExec()
		case "mssql":
			c.flagExec = c.mssqlFlags.defaultExec()
		case "rdp":
			c.flagExec = c.rdpFlags.defaultExec()
		case "kube":
			c.flagExec = c.kubeFlags.defaultExec()
		}
	}

	var addr netip.Addr
	if c.flagListenAddr == "" {
		c.flagListenAddr = "127.0.0.1"
	}
	addr, err := netip.ParseAddr(c.flagListenAddr)
	if err != nil {
		c.PrintCliError(fmt.Errorf("Error parsing listen address: %w", err))
		return base.CommandCliError
	}
	listenAddr := netip.AddrPortFrom(addr, uint16(c.flagListenPort))

	var clientProxy *apiproxy.ClientProxy

	authzString := c.flagAuthzToken
	switch {
	case authzString != "":
		if authzString == "-" {
			authBytes, err := io.ReadAll(os.Stdin)
			if err != nil {
				c.PrintCliError(fmt.Errorf("No authorization string was provided and encountered the following error attempting to read it from stdin: %w", err))
				return base.CommandUserError
			}
			if len(authBytes) == 0 {
				c.PrintCliError(errors.New("No authorization data read from stdin"))
				return base.CommandUserError
			}
			authzString = string(authBytes)
		}
		authzString = trimAuthzInput(authzString)

		if authzString == "" {
			c.PrintCliError(errors.New("Authorization data was empty"))
			return base.CommandUserError
		}

		if authzString[0] == '{' {
			// Attempt to decode the JSON output of an authorize-session call
			// and pull the token out of there
			sa := new(targets.SessionAuthorization)
			if err := json.Unmarshal([]byte(authzString), sa); err == nil {
				authzString = sa.AuthorizationToken
			}
		}

		sad, err := targets.SessionAuthorization{AuthorizationToken: authzString}.GetSessionAuthorizationData()
		if err != nil {
			c.PrintCliError(fmt.Errorf("Error decoding session authorization data: %w", err))
			return base.CommandUserError
		}
		c.sessInfo = SessionInfo{
			Protocol:         sad.Type,
			ConnectionLimit:  sad.ConnectionLimit,
			SessionId:        sad.SessionId,
			Endpoint:         sad.Endpoint,
			Type:             sad.Type,
			TargetId:         sad.TargetId,
			HostId:           sad.HostId,
			CaCertificate:    sad.CaCertificate,
			SshWorkerHostKey: sad.SshWorkerHostKey,
			TlsServerName:    sad.TlsServerName,

			KubernetesWorkerTls: sad.KubernetesWorkerTls,
			Certificate:         sad.Certificate,
			PrivateKey:          sad.PrivateKey,
		}

	default:
		client, err := c.Client()
		if c.WrapperCleanupFunc != nil {
			defer func() {
				if err := c.WrapperCleanupFunc(); err != nil {
					c.PrintCliError(fmt.Errorf("Error cleaning kms wrapper: %w", err))
				}
			}()
		}
		if err != nil {
			c.PrintCliError(fmt.Errorf("Error creating API client: %s", err))
			return base.CommandCliError
		}
		targetClient := targets.NewClient(client)

		var opts []targets.Option
		if len(c.flagHostId) != 0 {
			opts = append(opts, targets.WithHostId(c.flagHostId))
		}
		if len(c.flagTargetName) > 0 {
			opts = append(opts, targets.WithName(c.flagTargetName))
		}
		if len(c.FlagScopeId) > 0 {
			opts = append(opts, targets.WithScopeId(c.FlagScopeId))
		}
		if len(c.FlagScopeName) > 0 {
			opts = append(opts, targets.WithScopeName(c.FlagScopeName))
		}

		sar, err := targetClient.AuthorizeSession(c.Context, c.flagTargetId, opts...)
		if err != nil {
			if apiErr := api.AsServerError(err); apiErr != nil {
				c.PrintApiError(apiErr, "Error from controller when performing authorize-session action against given target")
				return base.CommandApiError
			}
			c.PrintCliError(fmt.Errorf("Error trying to authorize a session against target: %w", err))
			return base.CommandCliError
		}

		sa := sar.GetItem().(*targets.SessionAuthorization)
		c.sessInfo = SessionInfo{
			Protocol:        sa.Type,
			ConnectionLimit: sa.ConnectionLimit,
			SessionId:       sa.SessionId,
			Endpoint:        sa.Endpoint,
			Type:            sa.Type,
			TargetId:        sa.TargetId,
			HostId:          sa.HostId,
			Credentials:     sa.Credentials,
		}

		// the session was created specifically for this `boundary connect`
		// command, and should be closed as soon as the command has exited
		defer func() {
			var err error
			switch {
			case clientProxy != nil:
				err = clientProxy.CloseSession(0)
			default:
				// this is a weird special case. normally we let the client proxy end
				// the session, but it failed to be inited, so we need to create the
				// session client to ensure we don't leave hanging sessions
				sClient := sessions.NewClient(client)
				_, err = sClient.Cancel(c.Context, sa.SessionId, 0, sessions.WithAutomaticVersioning(true))
			}
			if err != nil {
				c.PrintCliError(fmt.Errorf("Error closing session after command end: %w", err))
			}
		}()

		authzString = sa.AuthorizationToken

		// The target's stored trust material travels in the token.
		sad, err := sa.GetSessionAuthorizationData()
		if err != nil {
			c.PrintCliError(fmt.Errorf("Error decoding session authorization data: %w", err))
			return base.CommandCliError
		}
		c.sessInfo.CaCertificate, c.sessInfo.TlsServerName = sad.CaCertificate, sad.TlsServerName
		c.sessInfo.SshWorkerHostKey = sad.SshWorkerHostKey
		c.sessInfo.KubernetesWorkerTls = sad.KubernetesWorkerTls
		c.sessInfo.Certificate, c.sessInfo.PrivateKey = sad.Certificate, sad.PrivateKey
	}

	// Before the listener opens. A session authorized here is canceled by the
	// defer above.
	if err := c.resolveHttpScheme(addr); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}

	connsLeftCh := make(chan int32)
	apiProxyOpts := []apiproxy.Option{apiproxy.WithConnectionsLeftCh(connsLeftCh)}
	if listenAddr.IsValid() {
		apiProxyOpts = append(apiProxyOpts, apiproxy.WithListenAddrPort(listenAddr))
	}
	// Only "connect ssh" launches a client it can make verify the worker.
	if c.sessInfo.SshWorkerHostKey && c.Func == "ssh" {
		c.pinned, err = newPinnedHostKeys(c.sessInfo.SessionId)
		if err != nil {
			c.PrintCliError(err)
			return base.CommandCliError
		}
		defer func() { _ = c.pinned.Remove() }()
		apiProxyOpts = append(apiProxyOpts, apiproxy.WithSshHostKeyCallback(c.pinned.Add))
	}
	clientProxy, err = apiproxy.New(
		c.proxyCtx,
		authzString,
		apiProxyOpts...,
	)
	if err != nil {
		c.PrintCliError(fmt.Errorf("Could not create client proxy: %w", err))
		return base.CommandCliError
	}
	c.sessInfo.Expiration = clientProxy.SessionExpiration()

	clientProxyCloseCh := make(chan struct{})
	connCountCloseCh := make(chan struct{})

	switch {
	case c.flagInactiveTimeout < 0:
		// timeout has been disabled, no need for option
	case c.flagInactiveTimeout == 0:
		// no timeout was specified, use protocol-specific defaults
		switch c.Func {
		case "rdp":
			apiProxyOpts = append(apiProxyOpts, apiproxy.WithInactivityTimeout(rdpDefaultTimeout))
		}
	default:
		// use provided timeout
		apiProxyOpts = append(apiProxyOpts, apiproxy.WithInactivityTimeout(c.flagInactiveTimeout))
	}

	proxyError := new(atomic.Error)
	go func() {
		defer close(clientProxyCloseCh)
		defer c.proxyCancel()
		if err = clientProxy.Start(apiProxyOpts...); err != nil {
			proxyError.Store(err)
		}
	}()
	go func() {
		defer close(connCountCloseCh)
		for {
			select {
			case <-c.proxyCtx.Done():
				// When the proxy exits it will cancel this even if we haven't
				// done it manually
				return
			case connsLeft := <-connsLeftCh:
				c.updateConnsLeft(connsLeft)
				if connsLeft == 0 {
					return
				}
			}
		}
	}()

	if c.Func == "connect" || c.httpInBrowser() {
		// "connect" indicates there is no subcommand to the connect function.
		// The only way a user will be able to connect to the session is by
		// connecting directly to the port and address we report to them here.

		proxyAddr := clientProxy.ListenerAddress(c.proxyCtx)
		if proxyAddr == "" {
			if err := proxyError.Load(); err != nil {
				c.PrintCliError(fmt.Errorf("Error starting proxy: %w", err))
				return base.CommandCliError
			}
			c.PrintCliError(fmt.Errorf("Error starting proxy: no address returned"))
			return base.CommandCliError
		}
		var clientProxyHost, clientProxyPort string
		clientProxyHost, clientProxyPort, err = util.SplitHostPort(proxyAddr)
		if err != nil && !errors.Is(err, util.ErrMissingPort) {
			c.PrintCliError(fmt.Errorf("error splitting listener addr: %w", err))
			return base.CommandCliError
		}
		c.sessInfo.Address = clientProxyHost

		if clientProxyPort != "" {
			c.sessInfo.Port, err = strconv.Atoi(clientProxyPort)
			if err != nil {
				c.PrintCliError(fmt.Errorf("error parsing listener port: %w", err))
				return base.CommandCliError
			}
		}
		switch base.Format(c.UI) {
		case "table":
			c.UI.Output(generateSessionInfoTableOutput(c.sessInfo))
		case "json":
			out, err := json.Marshal(&c.sessInfo)
			if err != nil {
				c.PrintCliError(fmt.Errorf("error marshaling session information: %w", err))
				return base.CommandCliError
			}
			c.UI.Output(string(out))
		}
		if c.httpInBrowser() {
			c.openBrowser(proxyAddr)
		}
	}

	if c.flagExec != "" {
		// Released when Run returns, so it also covers the removal of the
		// credential files below.
		stopHangup := c.cancelOnHangupForCredentialFiles()
		defer stopHangup()
		c.execCmdReturnValue = atomic.NewInt32(0)
		c.handleExec(clientProxy, passthroughArgs)
	}

	<-connCountCloseCh
	<-clientProxyCloseCh

	if c.execCmdReturnValue != nil {
		retCode = int(c.execCmdReturnValue.Load())
	}

	termInfo := TerminationInfo{Reason: "Unknown"}
	select {
	case <-c.Context.Done():
		termInfo.Reason = "Received shutdown signal"
	default:
		if c.execCmdReturnValue != nil {
			// Don't print out in this case, so ensure we clear it
			termInfo.Reason = ""
		} else if r := clientProxy.CloseReason(); r != "" {
			termInfo.Reason = r
		} else if err := proxyError.Load(); err != nil {
			termInfo.Reason = "Error from proxy client: " + err.Error()
		}
	}

	for _, f := range c.cleanupFuncs {
		if err := f(); err != nil {
			c.PrintCliError(err)
		}
	}

	if termInfo.Reason != "" {
		switch base.Format(c.UI) {
		case "table":
			c.UI.Output(generateTerminationInfoTableOutput(termInfo))
		case "json":
			out, err := json.Marshal(&termInfo)
			if err != nil {
				c.PrintCliError(fmt.Errorf("Error marshaling termination information: %w", err))
				return base.CommandCliError
			}
			c.UI.Output(string(out))
		}
	}

	return retCode
}

func (c *Command) printCredentials(creds []*targets.SessionCredential) error {
	if len(creds) == 0 {
		return nil
	}
	switch base.Format(c.UI) {
	case "table":
		c.UI.Output(generateCredentialTableOutput(creds))
	case "json":
		out, err := json.Marshal(&struct {
			Credentials []*targets.SessionCredential `json:"credentials"`
		}{
			Credentials: creds,
		})
		if err != nil {
			return fmt.Errorf("Error marshaling credential information: %w", err)
		}
		c.UI.Output(string(out))
	}
	return nil
}

func (c *Command) updateConnsLeft(connsLeft int32) {
	connInfo := ConnectionInfo{
		ConnectionsLeft: connsLeft,
	}

	if c.flagExec == "" {
		switch base.Format(c.UI) {
		case "table":
			c.UI.Output(generateConnectionInfoTableOutput(connInfo))
		case "json":
			out, err := json.Marshal(&connInfo)
			if err != nil {
				c.PrintCliError(fmt.Errorf("Error marshaling connection information: %w", err))
			}
			c.UI.Output(string(out))
		}
	}
}

func (c *Command) handleExec(clientProxy *apiproxy.ClientProxy, passthroughArgs []string) {
	defer c.proxyCancel()

	addr := clientProxy.ListenerAddress(context.Background())
	var host, port string
	var err error
	host, port, err = util.SplitHostPort(addr)
	if err != nil && !errors.Is(err, util.ErrMissingPort) {
		c.PrintCliError(fmt.Errorf("Error splitting listener addr: %w", err))
		c.execCmdReturnValue.Store(int32(3))
		return
	}

	var args []string
	var envs []string
	var argsErr error

	var creds apiproxy.Credentials
	if len(c.sessInfo.Credentials) > 0 {
		var err error
		creds, err = apiproxy.ParseCredentials(c.sessInfo.Credentials)
		if err != nil {
			c.PrintCliError(fmt.Errorf("Error interpreting secret: %w", err))
			c.execCmdReturnValue.Store(int32(3))
			return
		}
	}

	switch c.Func {
	case "http":
		httpArgs, err := c.httpFlags.buildArgs(c, port, host, addr)
		if err != nil {
			c.PrintCliError(fmt.Errorf("Error parsing session args: %w", err))
			c.execCmdReturnValue.Store(int32(3))
			return
		}
		args = append(args, httpArgs...)

	case "postgres":
		pgArgs, pgEnvs, pgCreds, pgErr := c.postgresFlags.buildArgs(c, port, host, addr, creds)
		if pgErr != nil {
			argsErr = pgErr
			break
		}
		args = append(args, pgArgs...)
		envs = append(envs, pgEnvs...)
		creds = pgCreds

	case "mysql":
		mysqlArgs, mysqlEnvs, mysqlCreds, mysqlErr := c.mysqlFlags.buildArgs(c, port, host, addr, creds)
		if mysqlErr != nil {
			argsErr = mysqlErr
			break
		}
		args = append(args, mysqlArgs...)
		envs = append(envs, mysqlEnvs...)
		creds = mysqlCreds

	case "mongo":
		mongoArgs, mongoEnvs, mongoCreds, mongoErr := c.mongoFlags.buildArgs(c, port, host, addr, creds)
		if mongoErr != nil {
			argsErr = mongoErr
			break
		}
		args = append(args, mongoArgs...)
		envs = append(envs, mongoEnvs...)
		creds = mongoCreds

	case "cassandra":
		cassandraArgs, cassandraEnvs, cassandraCreds, cassandraErr := c.cassandraFlags.buildArgs(c, port, host, addr, creds)
		if cassandraErr != nil {
			argsErr = cassandraErr
			break
		}
		args = append(args, cassandraArgs...)
		envs = append(envs, cassandraEnvs...)
		creds = cassandraCreds

	case "redis":
		redisArgs, redisEnvs, redisCreds, redisErr := c.redisFlags.buildArgs(c, port, host, addr, creds)
		if redisErr != nil {
			argsErr = redisErr
			break
		}
		args = append(args, redisArgs...)
		envs = append(envs, redisEnvs...)
		creds = redisCreds

	case "clickhouse":
		clickhouseArgs, clickhouseEnvs, clickhouseCreds, clickhouseErr := c.clickhouseFlags.buildArgs(c, port, host, addr, creds)
		if clickhouseErr != nil {
			argsErr = clickhouseErr
			break
		}
		args = append(args, clickhouseArgs...)
		envs = append(envs, clickhouseEnvs...)
		creds = clickhouseCreds
	case "mssql":
		mssqlArgs, mssqlEnvs, mssqlCreds, mssqlErr := c.mssqlFlags.buildArgs(c, port, host, addr, creds)
		if mssqlErr != nil {
			argsErr = mssqlErr
			break
		}
		args = append(args, mssqlArgs...)
		envs = append(envs, mssqlEnvs...)
		creds = mssqlCreds

	case "rdp":
		args = append(args, c.rdpFlags.buildArgs(c, port, host, addr)...)

	case "ssh":
		sshArgs, sshEnvs, sshCreds, sshErr := c.sshFlags.buildArgs(c, port, host, addr, creds)
		if sshErr != nil {
			argsErr = sshErr
			break
		}
		args = append(args, sshArgs...)
		envs = append(envs, sshEnvs...)
		creds = sshCreds

	case "kube":
		// Closing the terminal would otherwise kill this process before the
		// deferred cleanup removes the credential file. Installed before the
		// file exists and deferred before the cleanup, so it also covers it.
		stopHangup := cancelOnHangup(c.proxyCancel)
		defer stopHangup()
		trust, err := kubeTargetTrust(c.sessInfo.Type, c.sessInfo.CaCertificate, c.sessInfo.TlsServerName)
		if err != nil {
			c.PrintCliError(err)
			c.execCmdReturnValue.Store(int32(2))
			return
		}
		c.trust = trust
		var kubeIn *kubeExecInputs
		if c.sessInfo.KubernetesWorkerTls {
			kubeIn, err = c.prepareWorkerKubeconfig(c.sessInfo.SessionId, addr, c.sessInfo.Certificate, c.sessInfo.PrivateKey, c.sessInfo.Credentials)
		} else {
			kubeIn, err = c.prepareKubeconfig(c.sessInfo.Endpoint, addr, c.sessInfo.Credentials)
		}
		if err != nil {
			c.PrintCliError(fmt.Errorf("Failed to prepare kubeconfig: %w", err))
			c.execCmdReturnValue.Store(int32(2))
			return
		}
		if err := requireKubeconfigForKubernetesTarget(c.sessInfo.Type, kubeIn); err != nil {
			c.PrintCliError(err)
			c.execCmdReturnValue.Store(int32(2))
			return
		}
		if kubeIn != nil {
			// The kubeconfig carries the server, the TLS server name and
			// the credential, so no --server flag is passed and the
			// credential is not printed.
			defer func() { _ = kubeIn.Cleanup() }()
			envs = append(envs, kubeIn.Env...)
			creds = dropUsedCredential(creds, kubeIn.Used)
			break
		}
		// No credential file to remove: leave SIGHUP as it was.
		stopHangup()
		kubeArgs, err := c.kubeFlags.buildArgs(c, port, host, addr)
		if err != nil {
			c.PrintCliError(fmt.Errorf("Error parsing session args: %w", err))
			c.execCmdReturnValue.Store(int32(3))
			return
		}
		args = append(args, kubeArgs...)
	}

	if argsErr != nil {
		c.PrintCliError(fmt.Errorf("Failed to collect args: %w", argsErr))
		c.execCmdReturnValue.Store(int32(2))
		return
	}

	if err := c.printCredentials(creds.UnconsumedSessionCredentials()); err != nil {
		c.PrintCliError(fmt.Errorf("Failed to print credentials: %w", err))
		c.execCmdReturnValue.Store(int32(2))
		return
	}

	args = clientArgs(c.Func, passthroughArgs, args)

	stringReplacer := func(in, typ, replacer string) string {
		for _, style := range []string{
			fmt.Sprintf("{{boundary.%s}}", typ),
			fmt.Sprintf("{{ boundary.%s}}", typ),
			fmt.Sprintf("{{boundary.%s }}", typ),
			fmt.Sprintf("{{ boundary.%s }}", typ),
		} {
			in = strings.Replace(in, style, replacer, -1)
		}
		return in
	}

	for i := range args {
		args[i] = stringReplacer(args[i], "port", port)
		args[i] = stringReplacer(args[i], "ip", host)
		args[i] = stringReplacer(args[i], "addr", addr)
	}

	// NOTE: exec.CommandContext is a hard kill, so if used it leaves the
	// terminal in a weird state. It suffices to simply close the connection,
	// which already happens, so we don't need/want CommandContext here.
	cmd := exec.Command(c.flagExec, args...)
	// Add original and network related envs here
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("HADD_PROXIED_PORT=%s", port),
		fmt.Sprintf("HADD_PROXIED_IP=%s", host),
		fmt.Sprintf("HADD_PROXIED_ADDR=%s", addr),
	)
	// Envs that came from subcommand handling
	cmd.Env = append(cmd.Env, envs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmdExit := make(chan struct{})

	cmdError := func(err error) {
		if exitError, ok := err.(*exec.ExitError); ok {
			if exitError.Success() {
				c.execCmdReturnValue.Store(0)
				return
			}
			if ws, ok := exitError.Sys().(syscall.WaitStatus); ok {
				c.execCmdReturnValue.Store(int32(ws.ExitStatus()))
				return
			}
		}

		c.PrintCliError(fmt.Errorf("Failed to run command: %w", err))
		c.execCmdReturnValue.Store(2)
		return
	}

	go func() {
		defer close(cmdExit)
		if err := cmd.Start(); err != nil {
			cmdError(err)
			return
		}
		if err := cmd.Wait(); err != nil {
			cmdError(err)
			return
		}
		c.execCmdReturnValue.Store(0)
	}()

	for {
		select {
		case <-c.proxyCtx.Done():
			// the proxy exited for some reason, end the cmd since connections are no longer possible
			_ = endProcess(cmd.Process)
		case <-cmdExit:
			return
		}
	}
}

// clientArgs joins the arguments given after "--" to those built for the
// client. redis-cli reads everything after the first word that is not an option
// as the command to run, so for it the built options go first.
func clientArgs(fn string, passthrough, built []string) []string {
	if fn == "redis" {
		return append(built, passthrough...)
	}
	return append(passthrough, built...)
}
