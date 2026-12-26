// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package accessrequestscmd

// This file is adapted from sessionscmd/funcs.go and so keeps its upstream
// header.

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/accessrequests"
	"github.com/paktek123/hadd/internal/cmd/base"
)

const (
	flagJustification = "justification"
	flagGrant         = "grant"
	flagDuration      = "duration-seconds"
)

func init() {
	// The access request API takes no name or description.
	flagsMap["create"] = []string{"scope-id"}
	extraActionsFlagsMapFunc = extraActionsFlagsMapFuncImpl
	extraFlagsFunc = extraFlagsFuncImpl
	extraFlagsHandlingFunc = extraFlagsHandlingFuncImpl
	executeExtraActions = executeExtraActionsImpl
}

func extraActionsFlagsMapFuncImpl() map[string][]string {
	return map[string][]string{
		"create":  {flagJustification, flagGrant, flagTarget, flagDuration},
		"approve": {"id", "version", flagDuration},
		"deny":    {"id", "version"},
		"cancel":  {"id", "version"},
		"revoke":  {"id", "version"},
	}
}

type extraCmdVars struct {
	flagJustification string
	flagGrants        []string
	flagTargets       []string
	flagDuration      string
}

func extraFlagsFuncImpl(c *Command, set *base.FlagSets, f *base.FlagSet) {
	for _, name := range flagsMap[c.Func] {
		switch name {
		case flagJustification:
			f.StringVar(&base.StringVar{
				Name:   flagJustification,
				Target: &c.flagJustification,
				Usage:  "The justification for the request. It is treated as untrusted text and is length limited by the server.",
			})
		case flagGrant:
			f.StringSliceVar(&base.StringSliceVar{
				Name:   flagGrant,
				Target: &c.flagGrants,
				Usage:  "A grant string being requested. May be specified multiple times.",
			})
		case flagTarget:
			f.StringSliceVar(&base.StringSliceVar{
				Name:   flagTarget,
				Target: &c.flagTargets,
				Usage:  "A target id or target alias to request authorize-session on. May be specified multiple times. An alias is resolved to the target id before the request is sent; only the id is sent.",
			})
		case flagDuration:
			f.StringVar(&base.StringVar{
				Name:   flagDuration,
				Target: &c.flagDuration,
				Usage:  durationUsage(c.Func),
			})
		}
	}
}

func extraFlagsHandlingFuncImpl(c *Command, _ *base.FlagSets, opts *[]accessrequests.Option) bool {
	// The generated code converts the version to 32 bits. Refuse a value that
	// would silently become a different version.
	if c.Command != nil && (c.FlagVersion < 0 || c.FlagVersion > math.MaxUint32) {
		c.PrintCliError(fmt.Errorf("version must be between 0 and %d", uint32(math.MaxUint32)))
		return false
	}
	if c.flagJustification != "" {
		*opts = append(*opts, accessrequests.WithJustification(c.flagJustification))
	}
	grants := c.flagGrants
	if len(c.flagTargets) > 0 {
		added, err := targetGrants(c, c.flagTargets)
		if err != nil {
			c.PrintCliError(err)
			return false
		}
		grants = append(grants, added...)
	}
	if len(grants) > 0 {
		*opts = append(*opts, accessrequests.WithGrants(grants))
	}
	if c.flagDuration != "" {
		secs, ok := parseDurationSeconds(c.flagDuration)
		if !ok {
			c.UI.Error(fmt.Sprintf("Error parsing %q as a positive duration of at most %d seconds", c.flagDuration, uint64(math.MaxUint32)))
			return false
		}
		*opts = append(*opts, accessrequests.WithDurationSeconds(secs))
	}
	return true
}

func durationUsage(fn string) string {
	const format = " An integer number of seconds or a duration string such as 1h."
	if fn == "approve" {
		return "Grant access for less time than was requested. It may not be longer than the requested duration." + format
	}
	return "The requested access duration." + format
}

// parseDurationSeconds parses an integer number of seconds or a duration
// string. It rejects zero, negative, out-of-range and
// fractional-second values.
func parseDurationSeconds(in string) (uint32, bool) {
	if n, err := strconv.ParseUint(in, 10, 32); err == nil {
		return uint32(n), n > 0
	}
	d, err := time.ParseDuration(in)
	if err != nil || d < time.Second || d%time.Second != 0 || d.Seconds() > math.MaxUint32 {
		return 0, false
	}
	return uint32(d.Seconds()), true
}

func (c *Command) extraHelpFunc(helpMap map[string]func() string) string {
	var helpStr string
	switch c.Func {
	case "":
		return base.WrapForHelpText([]string{
			"Usage: hadd access-requests [sub command] [options] [args]",
			"",
			"  This command allows operations on Boundary access requests.",
			"",
			"    Create an access request:",
			"",
			`      $ hadd access-requests create -scope-id p_1234567890 -grant 'ids=*;type=target;actions=authorize-session' -duration-seconds 3600 -justification 'incident 42'`,
			"",
			"    Ask for one target by its alias or id:",
			"",
			"      $ hadd access-requests create -scope-id p_1234567890 -target prod-db -duration-seconds 1h",
			"",
			"  Please see the access-requests subcommand help for detailed usage information.",
		})
	case "approve", "deny", "cancel", "revoke":
		note := ""
		if c.Func == "revoke" {
			note = " Revoking ends an approved request before it expires."
		}
		helpStr = base.WrapForHelpText([]string{
			fmt.Sprintf("Usage: hadd access-requests %s [options] [args]", c.Func),
			"",
			fmt.Sprintf("  %s the access request specified by ID. The server decides who may do this; approval is never allowed for the requester.%s Example:", c.Func, note),
			"",
			fmt.Sprintf("    $ hadd access-requests %s -id ar_1234567890", c.Func),
			"",
			"",
		})
	default:
		helpStr = helpMap["base"]()
	}
	return helpStr + c.Flags().Help()
}

func executeExtraActionsImpl(c *Command, origResp *api.Response, origItem *accessrequests.AccessRequest, origItems []*accessrequests.AccessRequest, origError error, client *accessrequests.Client, version uint32, opts []accessrequests.Option) (*api.Response, *accessrequests.AccessRequest, []*accessrequests.AccessRequest, error) {
	var (
		res *accessrequests.AccessRequestUpdateResult
		err error
	)
	switch c.Func {
	case "approve":
		res, err = client.Approve(c.Context, c.FlagId, version, opts...)
	case "deny":
		res, err = client.Deny(c.Context, c.FlagId, version, opts...)
	case "cancel":
		res, err = client.Cancel(c.Context, c.FlagId, version, opts...)
	case "revoke":
		res, err = client.Revoke(c.Context, c.FlagId, version, opts...)
	default:
		return origResp, origItem, origItems, origError
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if c.Func == "approve" && c.flagDuration != "" {
		if err := checkShortened(res.GetItem(), c.flagDuration); err != nil {
			return nil, nil, nil, err
		}
	}
	return res.GetResponse(), res.GetItem(), nil, nil
}

// shortenedSkew allows for the difference between the controller and database
// clocks, which stamp the expiry and the decision.
const shortenedSkew = time.Minute

// checkShortened fails unless the approval really is limited to the requested
// duration. A controller that does not know the field ignores it and approves
// for the full request, which the approver must not mistake for success.
func checkShortened(item *accessrequests.AccessRequest, duration string) error {
	secs, ok := parseDurationSeconds(duration)
	if ok && item != nil && !item.DecidedTime.IsZero() && !item.ExpirationTime.IsZero() &&
		item.ExpirationTime.Sub(item.DecidedTime) <= time.Duration(secs)*time.Second+shortenedSkew {
		return nil
	}
	id := "(unknown)"
	if item != nil && item.Id != "" {
		id = stripControlChars(item.Id)
	}
	return fmt.Errorf("access request %s was approved, but the controller did not apply -duration-seconds; revoke it if the longer access is not wanted", id)
}

// The justification is intentionally not printed in list output.
func (c *Command) printListTable(items []*accessrequests.AccessRequest) string {
	if len(items) == 0 {
		return "No access requests found"
	}
	output := []string{"", "Access request information:"}
	for i, item := range items {
		if i > 0 {
			output = append(output, "")
		}
		id := item.Id
		if id == "" {
			id = "(not available)"
		}
		output = append(output, fmt.Sprintf("  ID:                    %s", id))
		if c.FlagRecursive && item.ScopeId != "" {
			output = append(output, fmt.Sprintf("    Scope ID:            %s", item.ScopeId))
		}
		if item.State != "" {
			output = append(output, fmt.Sprintf("    State:               %s", item.State))
		}
		if item.RequesterId != "" {
			output = append(output, fmt.Sprintf("    Requester ID:        %s", item.RequesterId))
		}
		if !item.CreatedTime.IsZero() {
			output = append(output, fmt.Sprintf("    Created Time:        %s", item.CreatedTime.Local().Format(time.RFC1123)))
		}
	}
	return base.WrapForHelpText(output)
}

func printItemTable(item *accessrequests.AccessRequest, resp *api.Response) string {
	nonAttributeMap := map[string]any{}
	if item.Id != "" {
		nonAttributeMap["ID"] = item.Id
	}
	if item.ScopeId != "" {
		nonAttributeMap["Scope ID"] = item.ScopeId
	}
	if item.Version != 0 {
		nonAttributeMap["Version"] = item.Version
	}
	if item.State != "" {
		nonAttributeMap["State"] = item.State
	}
	if item.RequesterId != "" {
		nonAttributeMap["Requester ID"] = item.RequesterId
	}
	if item.DurationSeconds != 0 {
		nonAttributeMap["Duration Seconds"] = item.DurationSeconds
	}
	if item.DecidedBy != "" {
		nonAttributeMap["Decided By"] = item.DecidedBy
	}
	if !item.CreatedTime.IsZero() {
		nonAttributeMap["Created Time"] = item.CreatedTime.Local().Format(time.RFC1123)
	}
	if !item.DecidedTime.IsZero() {
		nonAttributeMap["Decided Time"] = item.DecidedTime.Local().Format(time.RFC1123)
	}
	if !item.ExpirationTime.IsZero() {
		nonAttributeMap["Expiration Time"] = item.ExpirationTime.Local().Format(time.RFC1123)
	}

	maxLength := base.MaxAttributesLength(nonAttributeMap, nil, nil)
	ret := []string{
		"",
		"Access request information:",
		base.WrapMap(2, maxLength+2, nonAttributeMap),
	}
	// The justification is the requester's own text. It gets its own indented
	// section so that wrapping can never start one of its lines at the column of
	// a section header.
	if item.Justification != "" {
		ret = append(ret, "", "  Justification:", "    "+stripControlChars(oneLine(item.Justification)))
	}
	if len(item.Grants) > 0 {
		ret = append(ret, "", "  Grants:")
		for _, g := range item.Grants {
			ret = append(ret, fmt.Sprintf("    %s", stripControlChars(g)))
		}
	}
	return base.WrapForHelpText(ret)
}

// stripControlChars removes control characters (including ESC) from untrusted
// text before it is printed to a terminal, so terminal escape sequences cannot
// be injected into an approver's output.
func stripControlChars(in string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, in)
}

// oneLine turns line breaks and tabs into spaces, so that removing control
// characters afterwards does not join words together.
func oneLine(in string) string {
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(in)
}
