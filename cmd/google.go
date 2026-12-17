package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/oauth2"
	oauth2google "golang.org/x/oauth2/google"

	"github.com/bhargavakumark/auth-config/googleauth"
)

var (
	googleAccount   string
	googleGrant     string
	googleForce     bool
	googleCredsPath string
)

func newGoogleCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "google",
		Short: "Manage Google OAuth credentials",
	}
	cmd.AddCommand(newGoogleSetupCmd())
	cmd.AddCommand(newGoogleRefreshCmd())
	cmd.AddCommand(newGoogleShowCmd())
	return cmd
}

func newGoogleSetupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Set up a Google OAuth grant",
		RunE:  runGoogleSetup,
	}
	cmd.Flags().StringVar(&googleAccount, "account", "", "Google account email (defaults to the only account in config)")
	cmd.Flags().StringVar(&googleGrant, "grant", "", "Grant to set up: readonly, calendar, or gmail-write")
	cmd.Flags().BoolVar(&googleForce, "force", false, "Reconfigure even if the grant already exists")
	cmd.Flags().StringVar(&googleCredsPath, "credentials", "", "Path to Google OAuth client credentials JSON")
	return cmd
}

func newGoogleRefreshCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "refresh",
		Short: "Force a token refresh and save the new access token",
		RunE:  runGoogleRefresh,
	}
	cmd.Flags().StringVar(&googleAccount, "account", "", "Google account email (defaults to the only account in config)")
	cmd.Flags().StringVar(&googleGrant, "grant", "", "Grant to refresh: readonly, calendar, or gmail-write")
	return cmd
}

func newGoogleShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show stored Google accounts and tokens",
		RunE:  runGoogleShow,
	}
}

func loadGoogleOrEmpty() (*googleauth.Config, error) {
	cfg, err := googleauth.Load()
	if err == nil {
		return cfg, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return &googleauth.Config{}, nil
	}
	return nil, err
}

func resolveGoogleAccount(cfg *googleauth.Config, flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	if len(cfg.Accounts) == 1 {
		return cfg.Accounts[0].Account, nil
	}
	if len(cfg.Accounts) == 0 {
		return "", fmt.Errorf("no Google account in config; pass --account <email>")
	}
	return "", fmt.Errorf("multiple Google accounts in config; pass --account <email>")
}

func requireGrant() error {
	if googleGrant == "" {
		return fmt.Errorf("--grant is required (readonly, calendar, or gmail-write)")
	}
	return nil
}

func runGoogleSetup(cmd *cobra.Command, args []string) error {
	if err := requireGrant(); err != nil {
		return err
	}
	alias, err := googleauth.AliasForGrant(googleGrant)
	if err != nil {
		return err
	}
	cfg, err := loadGoogleOrEmpty()
	if err != nil {
		return fmt.Errorf("loading google config: %w", err)
	}
	account, err := resolveGoogleAccount(cfg, googleAccount)
	if err != nil {
		return err
	}
	acct := cfg.EnsureAccount(account)

	switch alias {
	case googleauth.TokenAliasGoogleReadonly:
		return setupGoogleReadonly(cfg, acct, googleForce)
	case googleauth.TokenAliasGoogleCalendar:
		return setupGoogleAdditionalGrant(cfg, acct, alias, googleauth.ScopeCalendarEvents, googleauth.ScopesGoogleReadonly, true)
	case googleauth.TokenAliasGoogleGmailWrite:
		return setupGoogleAdditionalGrant(cfg, acct, alias, googleauth.ScopeGmailWrite, googleauth.ScopesGoogleGmailWrite, false)
	}
	return fmt.Errorf("unsupported grant %q", googleGrant)
}

func setupGoogleReadonly(cfg *googleauth.Config, acct *googleauth.Account, force bool) error {
	reader := bufio.NewReader(os.Stdin)
	hasCredentials := acct.ClientCredentials.ClientID != "" && acct.ClientCredentials.ClientSecret != ""

	if hasCredentials && !force {
		tok := acct.FindToken(googleauth.TokenAliasGoogleReadonly)
		if tok != nil && !tok.NeedsSetup() {
			oauth2Cfg, err := googleauth.OAuthConfig(acct.ClientCredentials, googleauth.ScopesGoogleReadonly)
			if err != nil {
				return fmt.Errorf("creating oauth config: %w", err)
			}
			if _, err := googleauth.AuthorizedTokenSource(context.Background(), oauth2Cfg, tok.ToOAuth2Token(), acct.Account, googleauth.TokenAliasGoogleReadonly); err != nil {
				if !googleauth.IsAuthError(err) {
					return fmt.Errorf("google token refresh: %w", err)
				}
				fmt.Println("Google refresh token was rejected. Re-authorizing with browser...")
			} else {
				fmt.Println("Google readonly grant already configured. Use --force to reconfigure.")
				return nil
			}
		} else if tok != nil {
			fmt.Println("Google token has no usable refresh token. Re-authorizing with browser...")
		} else {
			fmt.Println("No Google token found. Generating new one with existing credentials...")
		}
	}

	fmt.Println("\n--- Google OAuth client credentials ---")
	credPath := googleCredsPath
	if credPath == "" {
		fmt.Print("Path to Google Cloud credentials JSON (leave blank to enter manually): ")
		credPath = strings.TrimSpace(readLine(reader))
	}
	if credPath != "" {
		data, err := os.ReadFile(credPath)
		if err != nil {
			return fmt.Errorf("reading credentials file: %w", err)
		}
		creds, err := oauth2google.ConfigFromJSON(data, googleauth.ScopesGoogleReadonly...)
		if err != nil {
			return fmt.Errorf("parsing credentials JSON: %w", err)
		}
		acct.ClientCredentials = googleauth.ClientCredentials{
			ClientID:     creds.ClientID,
			ClientSecret: creds.ClientSecret,
			AuthURI:      creds.Endpoint.AuthURL,
			TokenURI:     creds.Endpoint.TokenURL,
			RedirectURIs: []string{creds.RedirectURL},
		}
	} else {
		if acct.ClientCredentials.ClientID != "" {
			fmt.Printf("Client ID [%s, press ENTER to keep]: ", acct.ClientCredentials.ClientID)
		} else {
			fmt.Print("Client ID: ")
		}
		if v := strings.TrimSpace(readLine(reader)); v != "" {
			acct.ClientCredentials.ClientID = v
		}
		if acct.ClientCredentials.ClientSecret != "" {
			fmt.Printf("Client secret [%s, press ENTER to keep]: ", maskToken(acct.ClientCredentials.ClientSecret))
		} else {
			fmt.Print("Client secret: ")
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

	fmt.Println("\nStarting Google OAuth flow...")
	oauth2Cfg, err := googleauth.OAuthConfig(acct.ClientCredentials, googleauth.ScopesGoogleReadonly)
	if err != nil {
		return fmt.Errorf("creating oauth config: %w", err)
	}
	token, err := googleauth.RunOAuthFlow(oauth2Cfg)
	if err != nil {
		return fmt.Errorf("oauth failed: %w", err)
	}
	acct.SetToken(googleauth.TokenEntry{
		Alias:        googleauth.TokenAliasGoogleReadonly,
		Scopes:       googleauth.ScopesGoogleReadonly,
		CreatedAt:    time.Now(),
		AccessToken:  token.AccessToken,
		TokenType:    token.TokenType,
		RefreshToken: token.RefreshToken,
		Expiry:       token.Expiry,
	})
	if err := googleauth.Save(cfg); err != nil {
		return fmt.Errorf("saving google config: %w", err)
	}
	fmt.Println("Google readonly grant saved.")
	return nil
}

func setupGoogleAdditionalGrant(cfg *googleauth.Config, acct *googleauth.Account, alias, scope string, scopes []string, setTTL bool) error {
	if acct.ClientCredentials.ClientID == "" || acct.ClientCredentials.ClientSecret == "" {
		return fmt.Errorf("no Google OAuth client credentials in %s; run 'auth-config google setup --grant readonly --account %s' first", googleauth.ConfigPath(), acct.Account)
	}
	if !googleForce {
		if tok := acct.FindToken(alias); tok != nil {
			if setTTL {
				if !tok.IsExpired() {
					fmt.Printf("Grant %s already present. Use --force to grant it again.\n", googleGrant)
					return nil
				}
			} else if tok.RefreshToken != "" {
				fmt.Printf("Grant %s already present. Use --force to grant it again.\n", googleGrant)
				return nil
			}
		}
	}

	fmt.Printf("\n--- Google grant: %s (%s) ---\n", googleGrant, scope)
	oauth2Cfg, err := googleauth.OAuthConfig(acct.ClientCredentials, scopes)
	if err != nil {
		return fmt.Errorf("creating oauth config: %w", err)
	}
	token, err := googleauth.RunOAuthFlow(oauth2Cfg, oauth2.ApprovalForce)
	if err != nil {
		return fmt.Errorf("oauth failed: %w", err)
	}
	if token.RefreshToken == "" {
		return fmt.Errorf("Google returned no refresh token for %s; revoke this app at https://myaccount.google.com/permissions and re-run", scope)
	}
	now := time.Now()
	entry := googleauth.TokenEntry{
		Alias:        alias,
		Scopes:       scopes,
		CreatedAt:    now,
		AccessToken:  token.AccessToken,
		TokenType:    token.TokenType,
		RefreshToken: token.RefreshToken,
		Expiry:       token.Expiry,
	}
	if setTTL {
		entry.ExpiresAt = now.Add(googleauth.DefaultTokenTTL)
	}
	acct.SetToken(entry)
	if err := googleauth.Save(cfg); err != nil {
		return fmt.Errorf("saving google config: %w", err)
	}
	fmt.Printf("Grant %s saved.\n", googleGrant)
	return nil
}

func runGoogleRefresh(cmd *cobra.Command, args []string) error {
	if err := requireGrant(); err != nil {
		return err
	}
	alias, err := googleauth.AliasForGrant(googleGrant)
	if err != nil {
		return err
	}
	cfg, err := loadGoogleOrEmpty()
	if err != nil {
		return fmt.Errorf("loading google config: %w", err)
	}
	account, err := resolveGoogleAccount(cfg, googleAccount)
	if err != nil {
		return err
	}
	tok, err := googleauth.ForceRefresh(context.Background(), account, alias)
	if err != nil {
		return err
	}
	if tok.Expiry.IsZero() {
		fmt.Printf("Refresh worked for %s (%s); no access expiry returned.\n", account, alias)
	} else {
		fmt.Printf("Refresh worked for %s (%s); new access expiry %s.\n", account, alias, tok.Expiry.Format("2006-01-02 15:04:05 MST"))
	}
	return nil
}
