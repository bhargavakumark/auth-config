package kite

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Config holds Kite Connect credentials.
type Config struct {
	APIKey             string     `json:"api_key"`
	APISecret          string     `json:"api_secret"`
	AccessToken        string     `json:"access_token,omitempty"`
	AccessTokenUpdated *time.Time `json:"access_token_updated_at,omitempty"`
	ConsoleCookie      string     `json:"console_cookie,omitempty"`
	// ConsoleCookieUpdated is when the console cookie was last captured. The
	// console public_token is short-lived, so a cookie captured on an earlier
	// UTC day is treated as stale and re-captured.
	ConsoleCookieUpdated *time.Time `json:"console_cookie_updated_at,omitempty"`
}

// testOverride is set by tests to redirect config to a temp directory.
var testOverride string

// SetTestDir overrides the config directory for testing.
// Call with "" to reset.
func SetTestDir(dir string) {
	testOverride = dir
}

// configDir returns ~/.config/kite, or the test override if set.
func configDir() string {
	if testOverride != "" {
		return testOverride
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "kite")
}

// ConfigPath returns the path to the kite config file.
func ConfigPath() string {
	return filepath.Join(configDir(), "config.json")
}

// Load reads the kite config file.
func Load() (*Config, error) {
	data, err := os.ReadFile(ConfigPath())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("reading kite config %s: %w; run 'auth-config kite setup'", ConfigPath(), err)
		}
		return nil, fmt.Errorf("reading kite config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing kite config: %w", err)
	}
	return &cfg, nil
}

// Save writes the kite config to disk with 0600 permissions.
func Save(cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling kite config: %w", err)
	}
	dir := configDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating kite config dir: %w", err)
	}
	if err := os.WriteFile(ConfigPath(), data, 0600); err != nil {
		return fmt.Errorf("writing kite config: %w", err)
	}
	return nil
}

// SaveConsoleCookie saves the console cookie to the kite config and stamps
// the capture time. Passing an empty cookie clears both value and timestamp.
func SaveConsoleCookie(cookie string) error {
	cfg, err := Load()
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		cfg = &Config{}
	}
	cfg.ConsoleCookie = cookie
	if cookie == "" {
		cfg.ConsoleCookieUpdated = nil
	} else {
		now := time.Now()
		cfg.ConsoleCookieUpdated = &now
	}
	return Save(cfg)
}

// LoadConsoleCookie reads the stored console cookie, or "" if unset.
func LoadConsoleCookie() string {
	cfg, err := Load()
	if err != nil {
		return ""
	}
	return cfg.ConsoleCookie
}

// IsConsoleCookieFromToday reports whether the stored console cookie was
// captured today (UTC). A missing cookie or timestamp counts as stale.
func IsConsoleCookieFromToday() bool {
	cfg, err := Load()
	if err != nil || cfg.ConsoleCookie == "" || cfg.ConsoleCookieUpdated == nil {
		return false
	}
	updated := cfg.ConsoleCookieUpdated.In(time.UTC)
	now := time.Now().In(time.UTC)
	return updated.Year() == now.Year() && updated.YearDay() == now.YearDay()
}

// EnsureConsoleCookie keeps a console cookie captured today (UTC), or runs
// the browser capture flow and saves the result when missing or stale.
func EnsureConsoleCookie() error {
	if IsConsoleCookieFromToday() {
		fmt.Println("Console cookie is valid and from today (UTC). No action needed.")
		return nil
	}
	fmt.Println("Console cookie is missing or stale. Starting browser capture...")
	cookie, err := CaptureConsoleCookie()
	if err != nil {
		return err
	}
	if err := SaveConsoleCookie(cookie); err != nil {
		return fmt.Errorf("saving console cookie: %w", err)
	}
	fmt.Println("Console cookie saved.")
	return nil
}
