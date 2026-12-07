// Package config loads and saves hsadmin's small settings file.
// The API key is never stored here; see package secret. The file is
// owner-only because it holds the sign-in password's hash in server mode.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/nanosonde/hsadmin/internal/atomicfile"
)

const fileName = "config.json"

// Config is the persisted configuration.
type Config struct {
	// Server is the normalized headscale base URL, e.g. https://hs.example.net.
	Server string `json:"server,omitempty"`
	// Language is "de" or "en"; empty follows the browser.
	Language string `json:"language,omitempty"`
	// Theme is "light" or "dark"; empty follows the system.
	Theme string `json:"theme,omitempty"`
	// Password is the argon2id hash of the sign-in password (server mode).
	Password string `json:"password,omitempty"`
}

// Dir returns the configuration directory: override if set, otherwise
// <user config dir>/hsadmin (%AppData% on Windows, ~/Library/Application
// Support on macOS, ~/.config on Linux).
func Dir(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find user config directory: %w", err)
	}
	return filepath.Join(base, "hsadmin"), nil
}

// Ensure creates dir with owner-only permissions if it does not exist.
func Ensure(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	return nil
}

// Load reads the configuration. A missing file yields an empty Config.
func Load(dir string) (Config, error) {
	var c Config
	data, err := os.ReadFile(filepath.Join(dir, fileName))
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("parse %s: %w", filepath.Join(dir, fileName), err)
	}
	return c, nil
}

// Save writes the configuration atomically with owner-only permissions.
func Save(dir string, c Config) error {
	if err := Ensure(dir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, fileName), append(data, '\n'), 0o600)
}
