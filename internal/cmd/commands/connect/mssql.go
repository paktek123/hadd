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
	mssqlSynopsis = "Authorize a session against a target and invoke a SQL Server client to connect"
)

func mssqlOptions(c *Command, set *base.FlagSets) {
	f := set.NewFlagSet("SQL Server Options")

	f.StringVar(&base.StringVar{
		Name:       "style",
		Target:     &c.flagMssqlStyle,
		EnvVar:     "HADD_CONNECT_MSSQL_STYLE",
		Completion: complete.PredictSet("sqlcmd"),
		Default:    "sqlcmd",
		Usage:      `Specifies how the CLI will attempt to invoke a SQL Server client. This will also set a suitable default for -exec if a value was not specified. Currently-understood values are "sqlcmd".`,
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

type mssqlFlags struct {
	flagMssqlStyle string
}

func (f *mssqlFlags) defaultExec() string {
	return strings.ToLower(f.flagMssqlStyle)
}

// buildArgs returns the arguments and environment for the client. A brokered
// password is passed only in the environment, never on the command line.
func (f *mssqlFlags) buildArgs(c *Command, port, ip, _ string, creds proxy.Credentials) (args, envs []string, retCreds proxy.Credentials, retErr error) {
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

	switch strings.ToLower(f.flagMssqlStyle) {
	case "sqlcmd":
		server := "tcp:" + ip
		if port != "" {
			server += "," + port
		}
		args = append(args, "-S", server)
		if c.flagDbname != "" {
			args = append(args, "-d", c.flagDbname)
		}
		if username != "" {
			args = append(args, "-U", username)
		}
		if password != "" {
			envs = append(envs, "SQLCMDPASSWORD="+password)
		}
	default:
		return nil, nil, proxy.Credentials{}, fmt.Errorf("unsupported SQL Server style: %s", f.flagMssqlStyle)
	}
	return args, envs, retCreds, nil
}
