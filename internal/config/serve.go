package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// KeyServe is the talon.config.yaml block with the listen address `talon
// serve` uses when its --host and --port flags are not given (#575):
//
//	serve:
//	  host: 127.0.0.1
//	  port: 8080
//
// An explicit flag wins over the block; without the block the flags'
// defaults apply as before (every interface, port 8080).
const KeyServe = "serve"

// ServeListen returns the host and port the config file sets for `talon
// serve`: "" and 0 for what it does not set. A port that is not a number
// from 1 to 65535 is an error.
func ServeListen() (host string, port int, err error) {
	host = strings.TrimSpace(viper.GetString(KeyServe + ".host"))
	raw := viper.Get(KeyServe + ".port")
	switch v := raw.(type) {
	case nil:
		return host, 0, nil
	case int:
		port = v
	case int64:
		port = int(v)
	case uint64:
		port = int(v) //nolint:gosec // G115: range-checked below
	default:
		return "", 0, fmt.Errorf("serve.port must be a number from 1 to 65535, got %v", raw)
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("serve.port must be a number from 1 to 65535, got %d", port)
	}
	return host, port, nil
}
