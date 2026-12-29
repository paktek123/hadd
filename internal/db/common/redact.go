// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package common

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
)

const (
	hiddenURL    = "(database URL not shown)"
	redactedWord = "xxxxx"
)

// RedactURL returns a database URL that is safe to print: the password in the
// user information and in any password query parameter is replaced. It fails
// closed. Anything it cannot be sure about, including keyword/value connection
// strings, is replaced by a fixed placeholder.
func RedactURL(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return hiddenURL
	}
	if (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Opaque != "" {
		return hiddenURL
	}
	// An unescaped '#', '/' or '?' in a password ends the host early and leaves
	// the rest of the password, and the '@', in a later part of the URL.
	if u.Fragment != "" || strings.Contains(u.Path, "@") || strings.Contains(u.RawQuery, "@") {
		return hiddenURL
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return hiddenURL
	}
	var redacted bool
	for name := range query {
		if strings.Contains(strings.ToLower(name), "password") {
			query.Set(name, redactedWord)
			redacted = true
		}
	}
	if redacted {
		u.RawQuery = query.Encode()
	}
	return u.Redacted()
}

// CheckDSN refuses a connection string that the PostgreSQL driver cannot parse.
// The driver's own error can repeat a password, so it is not returned.
func CheckDSN(dsn string) error {
	// pgx.ParseConfig is what the driver uses. It checks more options than
	// pgconn.ParseConfig does.
	if _, err := pgx.ParseConfig(dsn); err != nil {
		return fmt.Errorf("invalid database connection string: %s", RedactURL(dsn))
	}
	return nil
}
