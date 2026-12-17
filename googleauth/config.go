package googleauth

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"golang.org/x/oauth2"

	"github.com/bhargavakumark/auth-config/loopback"
)

const (
	// TokenAliasGoogleReadonly is the alias for the drive+gmail read-only token.
	TokenAliasGoogleReadonly = "google-readonly"
	// TokenAliasGoogleCalendar is the alias for the calendar.events token that
	// google-cli's calendar sync writes with.
	TokenAliasGoogleCalendar = "google-calendar"
	// TokenAliasGoogleGmailWrite is the alias for the full Gmail access token,
	// needed for messages.delete.
	TokenAliasGoogleGmailWrite = "gmail-write"
	// DefaultTokenTTL is how long a token is valid (6 days).
	DefaultTokenTTL = 6 * 24 * time.Hour
)

// OAuth scopes this tool requests.
const (
	ScopeDriveReadonly  = "https://www.googleapis.com/auth/drive.readonly"
	ScopeGmailReadonly  = "https://www.googleapis.com/auth/gmail.readonly"
	ScopeCalendarEvents = "https://www.googleapis.com/auth/calendar.events"
	// ScopeGmailWrite allows read, modify, and permanent delete.
	ScopeGmailWrite = "https://mail.google.com/"
)

// ScopesGoogleReadonly are the scopes the drive+gmail read-only token needs.
var ScopesGoogleReadonly = []string{ScopeDriveReadonly, ScopeGmailReadonly}

// ScopesGoogleGmailWrite are the scopes the full Gmail token needs.
var ScopesGoogleGmailWrite = []string{ScopeGmailWrite}

// ClientCredentials holds the OAuth2 client credentials from Google Cloud Console.
type ClientCredentials struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	AuthURI      string   `json:"auth_uri"`
	TokenURI     string   `json:"token_uri"`
	RedirectURIs []string `json:"redirect_uris,omitempty"`
}

// TokenEntry represents a named OAuth2 token with its own expiry tracking.
type TokenEntry struct {
	Alias        string    `json:"alias"`
	Scopes       []string  `json:"scopes"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	AccessToken  string    `json:"access_token"`
	TokenType    string    `json:"token_type,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	Expiry       time.Time `json:"expiry,omitempty"`
}

// IsExpired returns true if the token's 6-day window has passed.
func (t *TokenEntry) IsExpired() bool {
	return time.Now().After(t.ExpiresAt)
}

// NeedsSetup reports whether the token can neither be used nor refreshed: it
// has no refresh token and its access token is missing or past expiry.
func (t *TokenEntry) NeedsSetup() bool {
	return t.RefreshToken == "" && (t.Expiry.IsZero() || time.Now().After(t.Expiry))
}

// ToOAuth2Token converts to an *oauth2.Token for use with the Google API client.
func (t *TokenEntry) ToOAuth2Token() *oauth2.Token {
	if t == nil {
		return nil
	}
	return &oauth2.Token{
		AccessToken:  t.AccessToken,
		TokenType:    t.TokenType,
		RefreshToken: t.RefreshToken,
		Expiry:       t.Expiry,
	}
}

// Account represents a single Google account with its credentials and tokens.
type Account struct {
	Account           string            `json:"account"`
	ClientCredentials ClientCredentials `json:"client_credentials"`
	Tokens            []TokenEntry      `json:"tokens,omitempty"`
}

// FindToken returns the token entry for the given alias, or nil.
func (a *Account) FindToken(alias string) *TokenEntry {
	for i := range a.Tokens {
		if a.Tokens[i].Alias == alias {
			return &a.Tokens[i]
		}
	}
	return nil
}

// SetToken stores the token under its alias, replacing an existing entry
// with the same alias. Returns the stored entry.
func (a *Account) SetToken(t TokenEntry) *TokenEntry {
	for i := range a.Tokens {
		if a.Tokens[i].Alias == t.Alias {
			a.Tokens[i] = t
			return &a.Tokens[i]
		}
	}
	a.Tokens = append(a.Tokens, t)
	return &a.Tokens[len(a.Tokens)-1]
}

// Config holds Google OAuth2 configuration for multiple accounts.
type Config struct {
	Accounts []Account `json:"accounts"`
}

// testOverride is set by tests to redirect config to a temp directory.
var testOverride string

// SetTestDir overrides the config directory for testing.
// Call with "" to reset.
func SetTestDir(dir string) {
	testOverride = dir
}

// configDir returns ~/.config/google, or the test override if set.
func configDir() string {
	if testOverride != "" {
		return testOverride
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "google")
}

// ConfigPath returns the path to the google config file.
func ConfigPath() string {
	return filepath.Join(configDir(), "config.json")
}

// Load reads the google config file.
func Load() (*Config, error) {
	data, err := os.ReadFile(ConfigPath())
	if err != nil {
		return nil, fmt.Errorf("reading google config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing google config: %w", err)
	}
	return &cfg, nil
}

// Save writes the google config to disk with 0600 permissions.
func Save(cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling google config: %w", err)
	}
	dir := configDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating google config dir: %w", err)
	}
	if err := os.WriteFile(ConfigPath(), data, 0600); err != nil {
		return fmt.Errorf("writing google config: %w", err)
	}
	return nil
}

// FindAccount returns the account entry for the given email, or nil if not found.
func (c *Config) FindAccount(email string) *Account {
	for i := range c.Accounts {
		if c.Accounts[i].Account == email {
			return &c.Accounts[i]
		}
	}
	return nil
}

// FindToken finds the token with the given alias across all accounts.
// Returns the first match. This is useful when you know the alias but not the account.
func (c *Config) FindToken(alias string) *TokenEntry {
	for i := range c.Accounts {
		if t := c.Accounts[i].FindToken(alias); t != nil {
			return t
		}
	}
	return nil
}

// EnsureAccount returns the account for the given email, creating it if needed.
func (c *Config) EnsureAccount(email string) *Account {
	if a := c.FindAccount(email); a != nil {
		return a
	}
	c.Accounts = append(c.Accounts, Account{Account: email})
	return &c.Accounts[len(c.Accounts)-1]
}

// OAuthConfig creates an *oauth2.Config from client credentials for the given
// scopes. RedirectURL is left empty on purpose: only the flow knows which port
// it managed to bind, so RunOAuthFlow sets it.
func OAuthConfig(creds ClientCredentials, scopes []string) (*oauth2.Config, error) {
	if creds.ClientID == "" || creds.ClientSecret == "" {
		return nil, fmt.Errorf("client ID and secret are required")
	}
	return &oauth2.Config{
		ClientID:     creds.ClientID,
		ClientSecret: creds.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:  creds.AuthURI,
			TokenURL: creds.TokenURI,
		},
		Scopes: scopes,
	}, nil
}

// RunOAuthFlow starts a local callback server, opens the browser for authorization,
// and exchanges the authorization code for a token. Extra options such as
// oauth2.ApprovalForce are passed through to the authorization URL.
func RunOAuthFlow(config *oauth2.Config, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	codeChan := make(chan string, 1)
	errorChan := make(chan error, 1)

	listenAddr := loopback.ListenAddr()
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("unable to bind callback server on %s (is another process, e.g. an ssh tunnel, using the port?): %w", listenAddr, err)
	}
	port, err := loopback.Port(listener)
	if err != nil {
		listener.Close()
		return nil, fmt.Errorf("resolving callback port: %w", err)
	}
	// The redirect URL has to name the port that was actually bound, so it is
	// set here rather than when the oauth config was built.
	config.RedirectURL = loopback.CallbackURL(port)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		if code == "" {
			errorChan <- fmt.Errorf("no authorization code in callback")
			http.Error(w, "Authorization failed", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `<html><head><title>Authorization Successful</title></head><body>
<h1>Authorization Successful!</h1><p>You can close this window.</p>
</body></html>`)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		codeChan <- code
	})

	server := &http.Server{
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			errorChan <- fmt.Errorf("server error: %w", err)
		}
		listener.Close()
	}()

	opts = append([]oauth2.AuthCodeOption{oauth2.AccessTypeOffline}, opts...)
	authURL := config.AuthCodeURL("state-token", opts...)
	fmt.Printf("Opening browser for authorization...\n")
	openBrowser(authURL)

	var authCode string
	select {
	case authCode = <-codeChan:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Shutdown(ctx)
	case err := <-errorChan:
		server.Shutdown(context.Background())
		return nil, fmt.Errorf("authorization error: %w", err)
	case <-time.After(3 * time.Minute):
		server.Shutdown(context.Background())
		return nil, fmt.Errorf("authorization timeout: no callback received within 3 minutes")
	}

	tok, err := config.Exchange(context.TODO(), authCode)
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", err)
	}
	return tok, nil
}

func openBrowser(url string) {
	var err error
	switch runtime.GOOS {
	case "windows":
		err = exec.Command("cmd", "/c", "start", "firefox", url).Start()
		if err != nil {
			err = exec.Command("cmd", "/c", "start", url).Start()
		}
	case "darwin":
		err = exec.Command("open", "-a", "Firefox", url).Start()
	case "linux":
		err = exec.Command("firefox", url).Start()
		if err != nil {
			err = exec.Command("xdg-open", url).Start()
		}
	default:
		err = fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
	if err != nil {
		log.Printf("Could not automatically open browser: %v", err)
		log.Printf("Please manually open: %v", url)
	}
}
