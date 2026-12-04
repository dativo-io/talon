//go:build !unix

package config

import (
	"errors"
	"os"
)

// readTrustedFile: ownership and permission bits cannot be checked here, so
// a credentials file is not loaded on this platform (Linux and macOS are
// the supported platforms).
func readTrustedFile(string, os.FileMode, int64) ([]byte, error) {
	return nil, errors.New("credentials_file is supported on Linux and macOS only; set the keys in the environment instead")
}
