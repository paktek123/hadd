// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionrecordingscmd

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"

	"github.com/paktek123/hadd/api"
)

// downloadFileMode is the mode of a newly created download: a recording can
// hold anything that was shown in the session, so only the owner may read it.
const downloadFileMode os.FileMode = 0o600

// maxDownloadNameSuffix bounds the search for a free default file name.
const maxDownloadNameSuffix = 1000

// createOutputFile opens the file named by -output. created is true when the
// file did not exist before. With noClobber an existing path, including a
// symbolic link, is an fs.ErrExist error. An existing file that is overwritten
// keeps its mode.
func createOutputFile(path string, noClobber bool) (f *os.File, created bool, err error) {
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, downloadFileMode)
	switch {
	case err == nil:
		return f, true, nil
	case noClobber || !errors.Is(err, fs.ErrExist):
		return nil, false, err
	}
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, downloadFileMode)
	return f, false, err
}

// createNextFile creates <id>.<ext>, or <id>.<ext>.<n> when that is taken. It
// never overwrites an existing file.
func createNextFile(baseName, mimeType string) (*os.File, error) {
	ext := castExt // Allow for backwards compatibility
	if mimeType == api.VideoMimeType {
		ext = webmExt
	}
	name := baseName + ext
	for i := 1; i <= maxDownloadNameSuffix; i++ {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, downloadFileMode)
		if !errors.Is(err, fs.ErrExist) {
			return f, err
		}
		name = baseName + ext + "." + strconv.Itoa(i)
	}
	return nil, errors.New("no free default file name, use -output")
}

// copyDownload copies r into f. When the copy fails and f was created by this
// download, it is removed so that a truncated recording is not left looking
// complete.
func copyDownload(f *os.File, r io.Reader, created bool) error {
	_, err := io.Copy(f, r)
	if err != nil && created {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}
	return err
}
