package kite

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"
)

// SetupOptions configures an interactive Kite Connect setup.
type SetupOptions struct {
	Force            bool
	SetConsoleCookie bool
	ConsoleCookie    string
	NoConsoleCapture bool
	APIKey           string
	APISecret        string
	In               io.Reader
	Out              io.Writer
}

// LoadOrEmpty loads the kite config, returning an empty config when the file
// does not exist. Other read or parse errors are returned.
func LoadOrEmpty() (*Config, error) {
	cfg, err := Load()
	if err == nil {
		return cfg, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return &Config{}, nil
	}
	return nil, err
}

// Setup runs the shared Kite setup flow: set or clear the console cookie
// directly, or provision Kite credentials and then handle the console cookie.
func Setup(opts SetupOptions) error {
	if opts.In == nil || opts.Out == nil {
		return fmt.Errorf("setup requires In and Out")
	}
	if opts.SetConsoleCookie && opts.NoConsoleCapture {
		return fmt.Errorf("--console-cookie and --no-console-cookie-capture cannot be used together")
	}
	if opts.SetConsoleCookie {
		val := opts.ConsoleCookie
		if val == "-" {
			data, err := io.ReadAll(opts.In)
			if err != nil {
				return fmt.Errorf("reading console cookie from stdin: %w", err)
			}
			val = strings.TrimSpace(string(data))
		}
		if err := SaveConsoleCookie(val); err != nil {
			return fmt.Errorf("saving console cookie: %w", err)
		}
		if val == "" {
			fmt.Fprintln(opts.Out, "Console cookie cleared.")
		} else {
			fmt.Fprintln(opts.Out, "Console cookie saved.")
		}
		return nil
	}
	if err := SetupCredentials(opts); err != nil {
		return err
	}
	return SetupConsoleCookieFlow(opts)
}

// SetupCredentials provisions the Kite API key/secret and daily access token.
func SetupCredentials(opts SetupOptions) error {
	if opts.In == nil || opts.Out == nil {
		return fmt.Errorf("setup requires In and Out")
	}
	reader := bufio.NewReader(opts.In)
	out := opts.Out
	cfg, err := LoadOrEmpty()
	if err != nil {
		return fmt.Errorf("loading kite config: %w", err)
	}
	hasCredentials := cfg.APIKey != "" && cfg.APISecret != ""

	if hasCredentials && !opts.Force {
		if cfg.AccessToken != "" && cfg.AccessTokenUpdated != nil {
			tokenUTC := cfg.AccessTokenUpdated.In(time.UTC)
			today := time.Now().In(time.UTC)
			if tokenUTC.Year() == today.Year() && tokenUTC.YearDay() == today.YearDay() {
				fmt.Fprintln(out, "Kite Connect already configured with a valid token (from today). Use --force to reconfigure.")
			} else {
				fmt.Fprintln(out, "Access token has expired (not from today). Refreshing with existing API key/secret...")
			}
		} else {
			fmt.Fprintln(out, "No access token found. Generating new one with existing credentials...")
		}
	}

	needsToken := !hasCredentials || opts.Force || cfg.AccessToken == "" || cfg.AccessTokenUpdated == nil ||
		cfg.AccessTokenUpdated.In(time.UTC).Year() != time.Now().In(time.UTC).Year() ||
		cfg.AccessTokenUpdated.In(time.UTC).YearDay() != time.Now().In(time.UTC).YearDay()
	if !needsToken {
		return nil
	}

	if !hasCredentials || opts.Force {
		fmt.Fprintln(out, "--- Kite Connect ---")
		if opts.APIKey != "" {
			cfg.APIKey = opts.APIKey
		} else if cfg.APIKey != "" {
			fmt.Fprintf(out, "API key [%s, press ENTER to keep]: ", cfg.APIKey)
			if v := strings.TrimSpace(readLine(reader)); v != "" {
				cfg.APIKey = v
			}
		} else {
			fmt.Fprint(out, "API key: ")
			if v := strings.TrimSpace(readLine(reader)); v != "" {
				cfg.APIKey = v
			}
		}
		if opts.APISecret != "" {
			cfg.APISecret = opts.APISecret
		} else if cfg.APISecret != "" {
			fmt.Fprintf(out, "API secret [%s, press ENTER to keep]: ", maskToken(cfg.APISecret))
			if v := strings.TrimSpace(readLine(reader)); v != "" {
				cfg.APISecret = v
			}
		} else {
			fmt.Fprint(out, "API secret: ")
			if v := strings.TrimSpace(readLine(reader)); v != "" {
				cfg.APISecret = v
			}
		}
	}
	if cfg.APIKey == "" || cfg.APISecret == "" {
		return fmt.Errorf("API key and secret are required")
	}
	fmt.Fprintln(out, "\nStarting Kite Connect OAuth flow...")
	accessToken, err := GenerateAccessToken(cfg.APIKey, cfg.APISecret)
	if err != nil {
		return fmt.Errorf("oauth failed: %w", err)
	}
	cfg.AccessToken = accessToken
	now := time.Now()
	cfg.AccessTokenUpdated = &now
	if err := Save(cfg); err != nil {
		return fmt.Errorf("saving kite config: %w", err)
	}
	fmt.Fprintln(out, "Kite Connect credentials saved.")
	return nil
}

// SetupConsoleCookieFlow captures a fresh console cookie, or prompts for a
// manual paste when NoConsoleCapture is set.
func SetupConsoleCookieFlow(opts SetupOptions) error {
	if opts.In == nil || opts.Out == nil {
		return fmt.Errorf("setup requires In and Out")
	}
	out := opts.Out
	if opts.NoConsoleCapture {
		if LoadConsoleCookie() != "" {
			return nil
		}
		fmt.Fprintln(out, "\n--- Console Cookie (optional, for tradebook access) ---")
		fmt.Fprintln(out, "Paste the cookie from the Zerodha console website (press ENTER twice to skip):")
		reader := bufio.NewReader(opts.In)
		if v := readMultiline(reader); v != "" {
			if err := SaveConsoleCookie(v); err != nil {
				return fmt.Errorf("saving console cookie: %w", err)
			}
			fmt.Fprintln(out, "Console cookie saved.")
		}
		return nil
	}
	if err := EnsureConsoleCookie(); err != nil {
		return fmt.Errorf("console cookie: %w", err)
	}
	return nil
}

func readLine(reader *bufio.Reader) string {
	line, _ := reader.ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

func readMultiline(reader *bufio.Reader) string {
	var lines []string
	for {
		line, err := reader.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line != "" {
			lines = append(lines, line)
		}
		if err != nil || line == "" {
			break
		}
	}
	return strings.Join(lines, "")
}

func maskToken(token string) string {
	if token == "" {
		return ""
	}
	if len(token) <= 8 {
		return strings.Repeat("*", len(token))
	}
	return token[:10] + "..." + token[len(token)-4:]
}
