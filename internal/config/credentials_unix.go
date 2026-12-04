//go:build unix

package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// readTrustedFile reads path without following a symbolic link at its last
// component and without blocking on a FIFO, and only when the opened file
// is a regular file owned by the current user with none of the forbidden
// permission bits. The checks are made on the opened descriptor, so the
// file that was checked is the file that is read.
func readTrustedFile(path string, forbidden os.FileMode, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is a symbolic link; it is not followed (put the file itself there)", path)
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("%s: its owner cannot be determined", path)
	}
	if uid := os.Geteuid(); st.Uid != uint32(uid) { //nolint:gosec // G115: a uid is non-negative
		return nil, fmt.Errorf("%s is owned by uid %d, not by you (uid %d): %w", path, st.Uid, uid, fs.ErrPermission)
	}
	if perm := info.Mode().Perm(); perm&forbidden != 0 {
		access := "read or change"
		if forbidden&0o044 == 0 {
			access = "change"
		}
		return nil, fmt.Errorf("%s has mode %04o: other users may %s it (chmod %04o %s)", path, perm, access, perm&^forbidden, path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxBytes)
	}
	return raw, nil
}
