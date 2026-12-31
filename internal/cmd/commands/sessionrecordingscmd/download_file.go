// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionrecordingscmd

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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
	// A link to a missing file would be created through the link and then
	// kept, truncated, if the download failed. Refuse it.
	if _, serr := os.Stat(path); errors.Is(serr, fs.ErrNotExist) {
		return nil, false, fmt.Errorf("%s is a symbolic link to a file that does not exist", path)
	}
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, downloadFileMode)
	return f, false, err
}

// createNextFile creates <id>.<ext>, or <id>.<ext>.<n> when that is taken. It
// never overwrites an existing file.
func createNextFile(baseName, mimeType string) (*os.File, error) {
	ext := castExt // Allow for backwards compatibility
	switch mimeType {
	case api.VideoMimeType:
		ext = webmExt
	case api.ImagesMimeType:
		ext = zipExt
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

// replaceRegularFile prepares to overwrite an existing regular file without
// touching it until the whole download has arrived. It returns a temporary file
// next to the target and a function that moves it into place; call it after the
// temporary file is closed. A symbolic link is followed, as a direct write
// would. ok is false when path is not an existing regular file (a device, a
// FIFO or nothing), which is then opened directly.
//
// The rename makes a new file: it is owned by the current user, keeps only the
// old permission bits, and other hard links of the old file keep the old bytes.
func replaceRegularFile(path string) (f *os.File, commit func() error, ok bool, err error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, nil, false, nil
	}
	st, err := os.Stat(target)
	if err != nil || !st.Mode().IsRegular() {
		return nil, nil, false, nil
	}
	// CreateTemp creates the file readable by the owner only.
	f, err = os.CreateTemp(filepath.Dir(target), ".hadd-download-*")
	if errors.Is(err, fs.ErrPermission) {
		return copyOverFile(target)
	}
	if err != nil {
		return nil, nil, true, err
	}
	if err := f.Chmod(st.Mode().Perm()); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, nil, true, err
	}
	tmp := f.Name()
	return f, func() error {
		if err := os.Rename(tmp, target); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}, true, nil
}

// copyOverFile is replaceRegularFile for a directory that cannot hold a new
// file. The download goes to the system temporary directory and is copied over
// target only when it is complete, so a failed download keeps the old bytes. A
// failure during the copy itself can leave target incomplete.
func copyOverFile(target string) (f *os.File, commit func() error, ok bool, err error) {
	// Refuse an unwritable target before downloading anything.
	probe, err := os.OpenFile(target, os.O_WRONLY, 0)
	if err != nil {
		return nil, nil, true, err
	}
	if err := probe.Close(); err != nil {
		return nil, nil, true, err
	}
	f, err = os.CreateTemp("", ".hadd-download-*")
	if err != nil {
		return nil, nil, true, err
	}
	tmp := f.Name()
	return f, func() (err error) {
		defer func() { _ = os.Remove(tmp) }()
		in, err := os.Open(tmp)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	}, true, nil
}
