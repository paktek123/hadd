// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package sessionrecordingscmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/mitchellh/cli"
	"github.com/mitchellh/go-wordwrap"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/sessionrecordings"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/posener/complete"
)

var (
	_ cli.Command             = (*DownloadCommand)(nil)
	_ cli.CommandAutocomplete = (*DownloadCommand)(nil)
)

const (
	castExt = ".cast" // default download file extension for Asciicast files (overridden when an output file is specified)
	webmExt = ".webm" // default download file extension for Webm files (overridden when an output file is specified)
	zipExt  = ".zip"  // default download file extension for the pictures of an rdp recording
)

type DownloadCommand struct {
	*base.Command
	flagMimeType string
}

func (c *DownloadCommand) Synopsis() string {
	return wordwrap.WrapString("Download a session recording", base.TermWidth)
}

func (c *DownloadCommand) Help() string {
	return base.WrapForHelpText([]string{
		"Usage: hadd session-recordings download [args]",
		"",
		"  Download a session recording resource. Example:",
		"",
		`    $ hadd session-recordings download -id sr_u6e9wJ8B8H`,
		"",
		"  The recording of an rdp target downloads as pictures of the screen:",
		"",
		`    $ hadd session-recordings download -id sr_u6e9wJ8B8H -mime-type application/zip`,
		"",
		"",
	}) + c.Flags().Help()
}

func (c *DownloadCommand) Flags() *base.FlagSets {
	set := c.FlagSet(base.FlagSetHTTP | base.FlagSetClient | base.FlagSetOutputFormat)
	f := set.NewFlagSet("Command Options")

	f.StringVar(&base.StringVar{
		Name:   "id",
		Target: &c.FlagId,
		Usage:  "The id of the session recording resource to download.",
	})
	f.StringVar(&base.StringVar{
		Name:    "output",
		Target:  &c.FlagOutputFile,
		Usage:   "An optional output file for the download. If not provided the recording id will be used with a \".cast\", \".webm\" or \".zip\" extension. Use \"-\" for stdout.",
		Aliases: []string{"o"},
	})
	f.BoolVar(&base.BoolVar{
		Name:    "no-clobber",
		Target:  &c.FlagNoClobber,
		Usage:   "An option to stop downloads that would overwrite existing files.",
		Aliases: []string{"nc"},
	})
	f.StringVar(&base.StringVar{
		Name:    "mime-type",
		Target:  &c.flagMimeType,
		Usage:   "The mime-type for the requested content.",
		Default: api.AsciiCastMimeType,
		Aliases: []string{"mt"},
	})
	return set
}

func (c *DownloadCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictAnything
}

func (c *DownloadCommand) AutocompleteFlags() complete.Flags {
	return c.Flags().Completions()
}

func (c *DownloadCommand) Run(args []string) int {
	f := c.Flags()

	if err := f.Parse(args); err != nil {
		c.PrintCliError(err)
		return base.CommandUserError
	}

	switch {
	case c.FlagId == "":
		c.PrintCliError(errors.New("ID must be provided via -id"))
		return base.CommandUserError
	case c.flagMimeType == "":
		c.flagMimeType = api.AsciiCastMimeType // Allow for backwards compatibility.
	}

	switch c.flagMimeType {
	case api.AsciiCastMimeType:
	case api.VideoMimeType:
	case api.ImagesMimeType:
	default:
		c.PrintCliError(fmt.Errorf("Unknown mime-type %q", c.flagMimeType))
		return base.CommandUserError
	}

	client, err := c.Client()
	if c.WrapperCleanupFunc != nil {
		defer func() {
			if err := c.WrapperCleanupFunc(); err != nil {
				c.PrintCliError(fmt.Errorf("Error cleaning kms wrapper: %w", err))
			}
		}()
	}
	if err != nil {
		c.PrintCliError(fmt.Errorf("Error creating API client: %w", err))
		return base.CommandCliError
	}

	sClient := sessionrecordings.NewClient(client)
	result, err := sClient.Download(c.Context, c.FlagId, sessionrecordings.WithMimeType(c.flagMimeType))
	if err != nil {
		if apiErr := api.AsServerError(err); apiErr != nil {
			c.PrintApiError(apiErr, "Error from controller when downloading session recording")
			return base.CommandApiError
		}
		c.PrintCliError(fmt.Errorf("Download error: %w", err))
		return base.CommandCliError
	}

	var outFile *os.File
	var created bool
	var commit func() error
	switch c.FlagOutputFile {
	case "-":
		outFile = os.Stdout
	case "":
		outFile, err = createNextFile(c.FlagId, c.flagMimeType)
		if err != nil {
			c.PrintCliError(fmt.Errorf("Unable to create download file: %w", err))
			return base.CommandCliError
		}
		created = true
		defer outFile.Close()
	default:
		replacing := false
		if !c.FlagNoClobber {
			outFile, commit, replacing, err = replaceRegularFile(c.FlagOutputFile)
		}
		if replacing {
			created = true // the temporary file is removed on failure
		} else {
			outFile, created, err = createOutputFile(c.FlagOutputFile, c.FlagNoClobber)
		}
		switch {
		case errors.Is(err, fs.ErrExist):
			c.PrintCliError(fmt.Errorf("Error trying to overwrite to an existing file %q when \"-nc\" was provided", c.FlagOutputFile))
			return base.CommandCliError
		case err != nil:
			c.PrintCliError(fmt.Errorf("Unable to create requested download file %q: %w", c.FlagOutputFile, err))
			return base.CommandCliError
		}
		defer outFile.Close()
	}

	if err := copyDownload(outFile, result, created); err != nil {
		c.PrintCliError(fmt.Errorf("Error reading download stream: %w", err))
		return base.CommandCliError
	}
	if c.FlagOutputFile != "-" {
		// A delayed write failure is only reported by Close.
		if err := outFile.Close(); err != nil {
			if created {
				_ = os.Remove(outFile.Name())
			}
			c.PrintCliError(fmt.Errorf("Error writing download file: %w", err))
			return base.CommandCliError
		}
	}
	if commit != nil {
		if err := commit(); err != nil {
			c.PrintCliError(fmt.Errorf("Unable to replace %q: %w", c.FlagOutputFile, err))
			return base.CommandCliError
		}
	}
	return base.CommandSuccess
}
