// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"fmt"
	"strings"

	"github.com/paktek123/hadd/api/proxy"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/posener/complete"
)

const (
	clickhouseSynopsis = "Authorize a session against a target and invoke a ClickHouse client to connect"
)

func clickhouseOptions(c *Command, set *base.FlagSets) {
	f := set.NewFlagSet("ClickHouse Options")

	f.StringVar(&base.StringVar{
		Name:       "style",
		Target:     &c.flagClickhouseStyle,
		EnvVar:     "HADD_CONNECT_CLICKHOUSE_STYLE",
		Completion: complete.PredictSet("clickhouse-client"),
		Default:    "clickhouse-client",
		Usage:      `Specifies how the CLI will attempt to invoke a ClickHouse client. This will also set a suitable default for -exec if a value was not specified. Currently-understood values are "clickhouse-client".`,
	})

	f.StringVar(&base.StringVar{
		Name:       "username",
		Target:     &c.flagUsername,
		EnvVar:     "HADD_CONNECT_USERNAME",
		Completion: complete.PredictNothing,
		Usage:      `Specifies the username to pass through to the client. May be overridden by credentials sourced from a credential store.`,
	})

	f.StringVar(&base.StringVar{
		Name:       "dbname",
		Target:     &c.flagDbname,
		EnvVar:     "HADD_CONNECT_DBNAME",
		Completion: complete.PredictNothing,
		Usage:      `Specifies the database name to pass through to the client.`,
	})
}

type clickhouseFlags struct {
	flagClickhouseStyle string
}

func (f *clickhouseFlags) defaultExec() string {
	return strings.ToLower(f.flagClickhouseStyle)
}

// buildArgs returns the arguments and environment for the client. A brokered
// password is passed only in the environment, never on the command line.
func (f *clickhouseFlags) buildArgs(c *Command, port, ip, _ string, creds proxy.Credentials) (args, envs []string, retCreds proxy.Credentials, retErr error) {
	var username, password string

	retCreds = creds
	if len(retCreds.UsernamePassword) > 0 {
		// Mark credential as consumed so it is not printed to the user
		retCreds.UsernamePassword[0].Consumed = true

		username = retCreds.UsernamePassword[0].Username
		password = retCreds.UsernamePassword[0].Password
	}
	if username == "" {
		username = c.flagUsername
	}

	switch strings.ToLower(f.flagClickhouseStyle) {
	case "clickhouse-client":
		args = append(args, "--host", ip)
		if port != "" {
			args = append(args, "--port", port)
		}
		if c.flagDbname != "" {
			args = append(args, "--database", c.flagDbname)
		}
		if username != "" {
			args = append(args, "--user", username)
		}
		if password != "" {
			envs = append(envs, "CLICKHOUSE_PASSWORD="+password)
		}
	default:
		return nil, nil, proxy.Credentials{}, fmt.Errorf("unsupported ClickHouse style: %s", f.flagClickhouseStyle)
	}
	return args, envs, retCreds, nil
}
