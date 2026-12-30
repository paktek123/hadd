// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/hashicorp/go-bexpr"
	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/paktek123/hadd/internal/target/tlstrust"
)

func init() {
	extraPostgresActionsFlagsMapFunc = extraPostgresActionsFlagsMapFuncImpl
	extraPostgresFlagsFunc = extraPostgresFlagsFuncImpl
	extraPostgresFlagsHandlingFunc = extraPostgresFlagsHandlingFuncImpl
	extraPostgresSynopsisFunc = extraPostgresSynopsisFuncImpl
}

func extraPostgresActionsFlagsMapFuncImpl() map[string][]string {
	return map[string][]string{
		"create": {
			"address", "default-port", "default-client-port", "session-max-seconds", mfaMaxAgeFlag, "session-connection-limit",
			"egress-worker-filter", "ingress-worker-filter",
			"with-alias-value", "with-alias-scope-id", "with-alias-authorize-session-host-id",
			"upstream-ca-certificate", "upstream-tls-server-name",
		},
		"update": {
			"address", "default-port", "default-client-port", "session-max-seconds", mfaMaxAgeFlag,
			"session-connection-limit", "egress-worker-filter", "ingress-worker-filter",
			"upstream-ca-certificate", "upstream-tls-server-name",
		},
	}
}

type extraPostgresCmdVars struct {
	flagDefaultPort            string
	flagDefaultClientPort      string
	flagSessionMaxSeconds      string
	flagMfaMaxAge              string
	flagSessionConnectionLimit string
	flagEgressWorkerFilter     string
	flagIngressWorkerFilter    string
	flagAddress                string
	flagWithAliasValue         string
	flagWithAliasScopeId       string
	flagWithAliasHostId        string
	flagUpstreamCaCertificate  string
	flagUpstreamTlsServerName  string
}

func (c *PostgresCommand) extraPostgresHelpFunc(helpMap map[string]func() string) string {
	var helpStr string
	switch c.Func {
	case "create":
		helpStr = base.WrapForHelpText([]string{
			"Usage: hadd targets create postgres [options] [args]",
			"",
			"  Create a postgres-type target. Example:",
			"",
			`    $ hadd targets create postgres -name orders -address db.internal.example.com \`,
			`        -upstream-ca-certificate file://ca.pem -upstream-tls-server-name db.internal.example.com`,
			"",
			"",
		})

	case "update":
		helpStr = base.WrapForHelpText([]string{
			"Usage: hadd targets update postgres [options] [args]",
			"",
			"  Update a postgres-type target given its ID. Example:",
			"",
			`    $ hadd targets update postgres -id tpg_1234567890 -name "orders" -description "The orders database"`,
			"",
			"",
		})
	}
	return helpStr + c.Flags().Help()
}

func extraPostgresFlagsFuncImpl(c *PostgresCommand, set *base.FlagSets, f *base.FlagSet) {
	fs := set.NewFlagSet("PostgreSQL Target Options")

	for _, name := range flagsPostgresMap[c.Func] {
		switch name {
		case "upstream-ca-certificate":
			fs.StringVar(&base.StringVar{
				Name:   "upstream-ca-certificate",
				Target: &c.flagUpstreamCaCertificate,
				Usage:  `The PEM CA certificate that verifies the database server, or a "file://" or "env://" reference to it. Sessions are refused without one.`,
			})
		case "upstream-tls-server-name":
			fs.StringVar(&base.StringVar{
				Name:   "upstream-tls-server-name",
				Target: &c.flagUpstreamTlsServerName,
				Usage:  "The name the database server's certificate is verified against. Sessions are refused without it.",
			})
		case "address":
			fs.StringVar(&base.StringVar{
				Name:   "address",
				Target: &c.flagAddress,
				Usage:  "Optionally, a valid network address to connect to for this target. Can not be used alongside host sources.",
			})
		case "default-port":
			fs.StringVar(&base.StringVar{
				Name:   "default-port",
				Target: &c.flagDefaultPort,
				Usage:  "Optionally, the default port to set on the target. If not specified, it will be set to 5432.",
			})
		case "default-client-port":
			fs.StringVar(&base.StringVar{
				Name:   "default-client-port",
				Target: &c.flagDefaultClientPort,
				Usage:  "The default client port to set on the target.",
			})
		case mfaMaxAgeFlag:
			mfaMaxAgeVar(fs, &c.flagMfaMaxAge)
		case "session-max-seconds":
			fs.StringVar(&base.StringVar{
				Name:   "session-max-seconds",
				Target: &c.flagSessionMaxSeconds,
				Usage:  `The maximum lifetime of the session, including all connections. Can be specified as an integer number of seconds or a duration string.`,
			})
		case "session-connection-limit":
			fs.StringVar(&base.StringVar{
				Name:   "session-connection-limit",
				Target: &c.flagSessionConnectionLimit,
				Usage:  "The maximum number of connections allowed for a session. -1 means unlimited.",
			})
		case "egress-worker-filter":
			fs.StringVar(&base.StringVar{
				Name:   "egress-worker-filter",
				Target: &c.flagEgressWorkerFilter,
				Usage:  "A boolean expression to filter which egress workers can handle sessions for this target.",
			})
		case "ingress-worker-filter":
			fs.StringVar(&base.StringVar{
				Name:   "ingress-worker-filter",
				Target: &c.flagIngressWorkerFilter,
				Usage:  "A boolean expression to filter which ingress workers can handle sessions for this target.",
			})
		case "with-alias-value":
			fs.StringVar(&base.StringVar{
				Name:   "with-alias-value",
				Target: &c.flagWithAliasValue,
				Usage:  "The value for an alias to be created for and at the same time as this target.",
			})
		case "with-alias-scope-id":
			fs.StringVar(&base.StringVar{
				Name:    "with-alias-scope-id",
				Target:  &c.flagWithAliasScopeId,
				Default: "global",
				Usage:   "The scope id for an alias to be created for and at the same time as this target.",
			})
		case "with-alias-authorize-session-host-id":
			fs.StringVar(&base.StringVar{
				Name:   "with-alias-authorize-session-host-id",
				Target: &c.flagWithAliasHostId,
				Usage:  "The authorize session host id flag used by an alias to be created for and at the same time as this target.",
			})
		}
	}
}

func extraPostgresFlagsHandlingFuncImpl(c *PostgresCommand, _ *base.FlagSets, opts *[]targets.Option) bool {
	switch c.flagDefaultPort {
	case "":
	case "null":
		*opts = append(*opts, targets.DefaultPostgresTargetDefaultPort())
	default:
		port, err := strconv.ParseUint(c.flagDefaultPort, 10, 32)
		if err != nil {
			c.UI.Error(fmt.Sprintf("Error parsing %q: %s", c.flagDefaultPort, err))
			return false
		}
		*opts = append(*opts, targets.WithPostgresTargetDefaultPort(uint32(port)))
	}

	switch c.flagDefaultClientPort {
	case "":
	case "null":
		*opts = append(*opts, targets.DefaultPostgresTargetDefaultClientPort())
	default:
		port, err := strconv.ParseUint(c.flagDefaultClientPort, 10, 32)
		if err != nil {
			c.UI.Error(fmt.Sprintf("Error parsing %q: %s", c.flagDefaultClientPort, err))
			return false
		}
		*opts = append(*opts, targets.WithPostgresTargetDefaultClientPort(uint32(port)))
	}

	if err := addMfaMaxAge(c.flagMfaMaxAge, opts); err != nil {
		c.UI.Error(err.Error())
		return false
	}

	switch c.flagSessionMaxSeconds {
	case "":
	case "null":
		*opts = append(*opts, targets.DefaultSessionMaxSeconds())
	default:
		var final uint32
		dur, err := strconv.ParseUint(c.flagSessionMaxSeconds, 10, 32)
		if err == nil {
			final = uint32(dur)
		} else {
			dur, err := time.ParseDuration(c.flagSessionMaxSeconds)
			if err != nil {
				c.UI.Error(fmt.Sprintf("Error parsing %q: %s", c.flagSessionMaxSeconds, err))
				return false
			}
			if dur <= 0 || dur.Seconds() > math.MaxUint32 {
				c.UI.Error(fmt.Sprintf("Error parsing %q: session-max-seconds must be between 1 second and %d seconds", c.flagSessionMaxSeconds, uint64(math.MaxUint32)))
				return false
			}
			final = uint32(dur.Seconds())
		}
		*opts = append(*opts, targets.WithSessionMaxSeconds(final))
	}

	switch c.flagSessionConnectionLimit {
	case "":
	case "null":
		*opts = append(*opts, targets.DefaultSessionConnectionLimit())
	default:
		limit, err := strconv.ParseInt(c.flagSessionConnectionLimit, 10, 32)
		if err != nil {
			c.UI.Error(fmt.Sprintf("Error parsing %q: %s", c.flagSessionConnectionLimit, err))
			return false
		}
		*opts = append(*opts, targets.WithSessionConnectionLimit(int32(limit)))
	}
	switch c.flagEgressWorkerFilter {
	case "":
	case "null":
		*opts = append(*opts, targets.DefaultEgressWorkerFilter())
	default:
		if _, err := bexpr.CreateEvaluator(c.flagEgressWorkerFilter); err != nil {
			c.UI.Error(fmt.Sprintf("Unable to successfully parse egress filter expression: %s", err))
			return false
		}
		*opts = append(*opts, targets.WithEgressWorkerFilter(c.flagEgressWorkerFilter))
	}
	switch c.flagIngressWorkerFilter {
	case "":
	case "null":
		*opts = append(*opts, targets.DefaultIngressWorkerFilter())
	default:
		if _, err := bexpr.CreateEvaluator(c.flagIngressWorkerFilter); err != nil {
			c.UI.Error(fmt.Sprintf("Unable to successfully parse ingress filter expression: %s", err))
			return false
		}
		*opts = append(*opts, targets.WithIngressWorkerFilter(c.flagIngressWorkerFilter))
	}

	switch c.flagAddress {
	case "":
	case "null":
		*opts = append(*opts, targets.DefaultAddress())
	default:
		*opts = append(*opts, targets.WithAddress(c.flagAddress))
	}

	switch c.flagUpstreamCaCertificate {
	case "":
	case "null":
		*opts = append(*opts, targets.DefaultPostgresTargetCaCertificate())
	default:
		ca, err := parseutil.ParsePath(c.flagUpstreamCaCertificate)
		if err != nil && !errors.Is(err, parseutil.ErrNotAUrl) {
			c.UI.Error(fmt.Sprintf("Error reading upstream-ca-certificate: %s", err))
			return false
		}
		if ca == "" {
			c.UI.Error("The upstream-ca-certificate value is empty")
			return false
		}
		// Refused before it is sent. The message never repeats the value.
		if tlstrust.ContainsPrivateKey(ca) {
			c.UI.Error("The upstream-ca-certificate value contains a private key. Pass a file with certificates only.")
			return false
		}
		*opts = append(*opts, targets.WithPostgresTargetCaCertificate(ca))
	}
	switch c.flagUpstreamTlsServerName {
	case "":
	case "null":
		*opts = append(*opts, targets.DefaultPostgresTargetTlsServerName())
	default:
		*opts = append(*opts, targets.WithPostgresTargetTlsServerName(c.flagUpstreamTlsServerName))
	}

	var aliasValue string
	switch c.flagWithAliasValue {
	case "":
	case "null":
		c.UI.Error("The with-alias-value flag cannot be set to null")
		return false
	default:
		aliasValue = c.flagWithAliasValue
	}

	var aliasScopeId string
	switch c.flagWithAliasScopeId {
	case "":
	case "null":
		c.UI.Error("The with-alias-scope-id flag cannot be set to null")
		return false
	default:
		aliasScopeId = c.flagWithAliasScopeId
	}

	var aliasHostId string
	switch c.flagWithAliasHostId {
	case "":
	case "null":
		c.UI.Error("The with-alias-authorize-session-host-id flag cannot be set to null")
		return false
	default:
		aliasHostId = c.flagWithAliasHostId
	}

	switch {
	case aliasValue != "" && aliasScopeId == "":
		c.UI.Error("The with-alias-value flag must be used with the with-alias-scope-id flag")
		return false
	case aliasValue != "" && aliasScopeId != "":
		a := targets.Alias{
			Value:   aliasValue,
			ScopeId: aliasScopeId,
		}
		if aliasHostId != "" {
			a.Attributes = &targets.TargetAliasAttributes{
				AuthorizeSessionArguments: &targets.AuthorizeSessionArguments{
					HostId: aliasHostId,
				},
			}
		}
		*opts = append(*opts, targets.WithAliases([]targets.Alias{a}))
	}

	return true
}

func extraPostgresSynopsisFuncImpl(c *PostgresCommand) string {
	if c.Func == "update" {
		return "Update a postgres-type target"
	}
	return "Create a postgres-type target"
}
