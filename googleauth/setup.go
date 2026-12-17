package googleauth

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
	oauth2google "golang.org/x/oauth2/google"
)

// SetupOptions configures an interactive Google grant setup.
type SetupOptions struct {
	Account         string
	Grant           string
	Force           bool
	CredentialsPath string
	In              io.Reader
	Out             io.Writer
}

// LoadOrEmpty loads the Google config, returning an empty config when the file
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

// SetupGrant sets up one Google OAuth grant. It is the shared implementation
// used by both the auth-config CLI and consumer wrappers.
func SetupGrant(opts SetupOptions) error {
	if strings.TrimSpace(opts.Account) == "" {
		return fmt.Errorf("account is required")
	}
	if opts.In == nil || opts.Out == nil {
		return fmt.Errorf("setup requires In and Out")
	}
	alias, err := AliasForGrant(opts.Grant)
	if err != nil {
		return err
	}
	cfg, err := LoadOrEmpty()
	if err != nil {
		return fmt.Errorf("loading google config: %w", err)
	}
	acct := cfg.EnsureAccount(opts.Account)

	switch alias {
	case TokenAliasGoogleReadonly:
		return setupReadonly(cfg, acct, opts)
	case TokenAliasGoogleCalendar:
		return setupAdditionalGrant(cfg, acct, opts, alias, ScopeCalendarEvents, []string{ScopeCalendarEvents}, true)
	case TokenAliasGoogleGmailWrite:
		return setupAdditionalGrant(cfg, acct, opts, alias, ScopeGmailWrite, ScopesGoogleGmailWrite, false)
	}
	return fmt.Errorf("unsupported grant %q", opts.Grant)
}

func setupReadonly(cfg *Config, acct *Account, opts SetupOptions) error {
	reader := bufio.NewReader(opts.In)
	out := opts.Out
	hasCredentials := acct.ClientCredentials.ClientID != "" && acct.ClientCredentials.ClientSecret != ""

	if hasCredentials && !opts.Force {
		tok := acct.FindToken(TokenAliasGoogleReadonly)
		if tok != nil && !tok.NeedsSetup() {
			oauth2Cfg, err := OAuthConfig(acct.ClientCredentials, ScopesGoogleReadonly)
			if err != nil {
				return fmt.Errorf("creating oauth config: %w", err)
			}
			if _, err := AuthorizedTokenSource(context.Background(), oauth2Cfg, tok.ToOAuth2Token(), acct.Account, TokenAliasGoogleReadonly); err != nil {
				if !IsAuthError(err) {
					return fmt.Errorf("google token refresh: %w", err)
				}
				fmt.Fprintln(out, "Google refresh token was rejected. Re-authorizing with browser...")
			} else {
				fmt.Fprintln(out, "Google readonly grant already configured. Use --force to reconfigure.")
				return nil
			}
		} else if tok != nil {
			fmt.Fprintln(out, "Google token has no usable refresh token. Re-authorizing with browser...")
		} else {
			fmt.Fprintln(out, "No Google token found. Generating new one with existing credentials...")
		}
	}

	fmt.Fprintln(out, "\n--- Google OAuth client credentials ---")
	credPath := opts.CredentialsPath
	if credPath == "" {
		fmt.Fprint(out, "Path to Google Cloud credentials JSON (leave blank to enter manually): ")
		credPath = strings.TrimSpace(readLine(reader))
	}
	if credPath != "" {
		data, err := os.ReadFile(credPath)
		if err != nil {
			return fmt.Errorf("reading credentials file: %w", err)
		}
		creds, err := oauth2google.ConfigFromJSON(data, ScopesGoogleReadonly...)
		if err != nil {
			return fmt.Errorf("parsing credentials JSON: %w", err)
		}
		acct.ClientCredentials = ClientCredentials{
			ClientID:     creds.ClientID,
			ClientSecret: creds.ClientSecret,
			AuthURI:      creds.Endpoint.AuthURL,
			TokenURI:     creds.Endpoint.TokenURL,
			RedirectURIs: []string{creds.RedirectURL},
		}
	} else {
		if acct.ClientCredentials.ClientID != "" {
			fmt.Fprintf(out, "Client ID [%s, press ENTER to keep]: ", acct.ClientCredentials.ClientID)
		} else {
			fmt.Fprint(out, "Client ID: ")
		}
		if v := strings.TrimSpace(readLine(reader)); v != "" {
			acct.ClientCredentials.ClientID = v
		}
		if acct.ClientCredentials.ClientSecret != "" {
			fmt.Fprintf(out, "Client secret [%s, press ENTER to keep]: ", maskToken(acct.ClientCredentials.ClientSecret))
		} else {
			fmt.Fprint(out, "Client secret: ")
		}
		if v := strings.TrimSpace(readLine(reader)); v != "" {
			acct.ClientCredentials.ClientSecret = v
		}
		if acct.ClientCredentials.AuthURI == "" {
			acct.ClientCredentials.AuthURI = "https://accounts.google.com/o/oauth2/auth"
		}
		if acct.ClientCredentials.TokenURI == "" {
			acct.ClientCredentials.TokenURI = "https://oauth2.googleapis.com/token"
		}
	}

	if acct.ClientCredentials.ClientID == "" || acct.ClientCredentials.ClientSecret == "" {
		return fmt.Errorf("client ID and secret are required")
	}

	fmt.Fprintln(out, "\nStarting Google OAuth flow...")
	oauth2Cfg, err := OAuthConfig(acct.ClientCredentials, ScopesGoogleReadonly)
	if err != nil {
		return fmt.Errorf("creating oauth config: %w", err)
	}
	token, err := RunOAuthFlow(oauth2Cfg)
	if err != nil {
		return fmt.Errorf("oauth failed: %w", err)
	}
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleReadonly,
		Scopes:       ScopesGoogleReadonly,
		CreatedAt:    time.Now(),
		AccessToken:  token.AccessToken,
		TokenType:    token.TokenType,
		RefreshToken: token.RefreshToken,
		Expiry:       token.Expiry,
	})
	if err := Save(cfg); err != nil {
		return fmt.Errorf("saving google config: %w", err)
	}
	fmt.Fprintln(out, "Google readonly grant saved.")
	return nil
}

func setupAdditionalGrant(cfg *Config, acct *Account, opts SetupOptions, alias, scope string, scopes []string, setTTL bool) error {
	out := opts.Out
	if acct.ClientCredentials.ClientID == "" || acct.ClientCredentials.ClientSecret == "" {
		return fmt.Errorf("no Google OAuth client credentials in %s; run 'auth-config google setup --grant readonly --account %s' first", ConfigPath(), acct.Account)
	}
	if !opts.Force {
		if tok := acct.FindToken(alias); tok != nil {
			if setTTL {
				if !tok.IsExpired() {
					fmt.Fprintf(out, "Grant %s already present. Use --force to grant it again.\n", opts.Grant)
					return nil
				}
			} else if tok.RefreshToken != "" {
				fmt.Fprintf(out, "Grant %s already present. Use --force to grant it again.\n", opts.Grant)
				return nil
			}
		}
	}

	fmt.Fprintf(out, "\n--- Google grant: %s (%s) ---\n", opts.Grant, scope)
	oauth2Cfg, err := OAuthConfig(acct.ClientCredentials, scopes)
	if err != nil {
		return fmt.Errorf("creating oauth config: %w", err)
	}
	token, err := RunOAuthFlow(oauth2Cfg, oauth2.ApprovalForce)
	if err != nil {
		return fmt.Errorf("oauth failed: %w", err)
	}
	if token.RefreshToken == "" {
		return fmt.Errorf("Google returned no refresh token for %s; revoke this app at https://myaccount.google.com/permissions and re-run", scope)
	}
	now := time.Now()
	entry := TokenEntry{
		Alias:        alias,
		Scopes:       scopes,
		CreatedAt:    now,
		AccessToken:  token.AccessToken,
		TokenType:    token.TokenType,
		RefreshToken: token.RefreshToken,
		Expiry:       token.Expiry,
	}
	if setTTL {
		entry.ExpiresAt = now.Add(DefaultTokenTTL)
	}
	acct.SetToken(entry)
	if err := Save(cfg); err != nil {
		return fmt.Errorf("saving google config: %w", err)
	}
	fmt.Fprintf(out, "Grant %s saved.\n", opts.Grant)
	return nil
}

func readLine(reader *bufio.Reader) string {
	line, _ := reader.ReadString('\n')
	return strings.TrimRight(line, "\r\n")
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
