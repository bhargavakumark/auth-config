package googleauth

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"time"

	"golang.org/x/oauth2"
)

// ErrAuthFailed marks a refresh token that Google rejected.
var ErrAuthFailed = errors.New("google auth failed")

// IsAuthError reports whether err is a rejected-refresh auth failure.
func IsAuthError(err error) bool {
	return errors.Is(err, ErrAuthFailed)
}

// refreshRejectCode returns the OAuth error code when Google definitively
// rejected the refresh token.
func refreshRejectCode(err error) (string, bool) {
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		return "", false
	}
	switch re.ErrorCode {
	case "invalid_grant", "invalid_client", "unauthorized_client", "deleted_client":
		return re.ErrorCode, true
	}
	return "", false
}

func missingGoogleConfigError(err error, account, alias string) error {
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	readonly := "auth-config google setup --grant readonly --account " + account
	grant := GrantForAlias(alias)
	if grant == "readonly" {
		return fmt.Errorf("no Google config at %s; run '%s': %w", ConfigPath(), readonly, err)
	}
	return fmt.Errorf("no Google config at %s; run '%s' then 'auth-config google setup --grant %s --account %s': %w", ConfigPath(), readonly, grant, account, err)
}

// ClearRefreshToken removes the rejected refresh token for the given account
// and alias. The access token is left alone; it may still be valid until Expiry.
func ClearRefreshToken(account, alias string) error {
	cfg, err := Load()
	if err != nil {
		return missingGoogleConfigError(err, account, alias)
	}
	acct := cfg.FindAccount(account)
	if acct == nil {
		return fmt.Errorf("account %q not found in %s", account, ConfigPath())
	}
	tok := acct.FindToken(alias)
	if tok == nil {
		return nil
	}
	tok.RefreshToken = ""
	return Save(cfg)
}

// AuthorizedTokenSource returns a token source that refreshes the access token
// when it is past expiry. A refresh rejected by Google clears the stored
// refresh token for account/alias and returns an error wrapping ErrAuthFailed.
// Network errors do not clear it.
func AuthorizedTokenSource(ctx context.Context, config *oauth2.Config, tok *oauth2.Token, account, alias string) (oauth2.TokenSource, error) {
	src := config.TokenSource(ctx, tok)
	if _, err := src.Token(); err != nil {
		if code, rejected := refreshRejectCode(err); rejected {
			setup := "auth-config google setup --grant " + GrantForAlias(alias) + " --account " + account
			if clearErr := ClearRefreshToken(account, alias); clearErr != nil {
				return nil, fmt.Errorf("%w: refresh token rejected by Google (%s); run '%s'; also failed to clear refresh token: %v: %w", ErrAuthFailed, code, setup, clearErr, err)
			}
			return nil, fmt.Errorf("%w: refresh token rejected by Google (%s); run '%s': %w", ErrAuthFailed, code, setup, err)
		}
		return nil, fmt.Errorf("google token refresh failed: %w", err)
	}
	return src, nil
}

// Client returns an HTTP client for the stored token of account/alias. It
// refreshes the token if needed and never starts a browser.
func Client(ctx context.Context, account, alias string) (*http.Client, error) {
	cfg, err := Load()
	if err != nil {
		return nil, missingGoogleConfigError(err, account, alias)
	}
	acct := cfg.FindAccount(account)
	if acct == nil {
		return nil, fmt.Errorf("account %q not found in %s", account, ConfigPath())
	}
	tok := acct.FindToken(alias)
	if tok == nil {
		return nil, fmt.Errorf("no %s token for %q in %s; run 'auth-config google setup --grant %s --account %s'", alias, account, ConfigPath(), GrantForAlias(alias), account)
	}
	if tok.NeedsSetup() {
		return nil, fmt.Errorf("%s token for %q has no usable refresh token; run 'auth-config google setup --grant %s --account %s'", alias, account, GrantForAlias(alias), account)
	}
	oauth2Cfg, err := OAuthConfig(acct.ClientCredentials, tok.Scopes)
	if err != nil {
		return nil, fmt.Errorf("google oauth config for %q: %w", account, err)
	}
	src, err := AuthorizedTokenSource(ctx, oauth2Cfg, tok.ToOAuth2Token(), account, alias)
	if err != nil {
		return nil, err
	}
	return oauth2.NewClient(ctx, src), nil
}

// ForceRefresh refreshes the stored token for account/alias even when the
// current access token is still valid, then saves the new access token and
// expiry. A rejected refresh clears only the stored refresh token.
func ForceRefresh(ctx context.Context, account, alias string) (*TokenEntry, error) {
	cfg, err := Load()
	if err != nil {
		return nil, missingGoogleConfigError(err, account, alias)
	}
	acct := cfg.FindAccount(account)
	if acct == nil {
		return nil, fmt.Errorf("account %q not found in %s", account, ConfigPath())
	}
	tok := acct.FindToken(alias)
	if tok == nil {
		return nil, fmt.Errorf("no %s token for %q in %s; run 'auth-config google setup --grant %s --account %s'", alias, account, ConfigPath(), GrantForAlias(alias), account)
	}
	if tok.RefreshToken == "" {
		return nil, fmt.Errorf("%s token for %q has no refresh token; run 'auth-config google setup --grant %s --account %s'", alias, account, GrantForAlias(alias), account)
	}
	oauth2Cfg, err := OAuthConfig(acct.ClientCredentials, tok.Scopes)
	if err != nil {
		return nil, fmt.Errorf("google oauth config for %q: %w", account, err)
	}
	forced := tok.ToOAuth2Token()
	forced.Expiry = time.Unix(0, 0)
	src, err := AuthorizedTokenSource(ctx, oauth2Cfg, forced, account, alias)
	if err != nil {
		return nil, err
	}
	fresh, err := src.Token()
	if err != nil {
		return nil, fmt.Errorf("google token refresh failed: %w", err)
	}
	tok.AccessToken = fresh.AccessToken
	tok.TokenType = fresh.TokenType
	if fresh.RefreshToken != "" {
		tok.RefreshToken = fresh.RefreshToken
	}
	tok.Expiry = fresh.Expiry
	if err := Save(cfg); err != nil {
		return nil, fmt.Errorf("saving google config: %w", err)
	}
	return tok, nil
}

// GrantForAlias maps a stored token alias to the setup --grant value.
func GrantForAlias(alias string) string {
	switch alias {
	case TokenAliasGoogleReadonly:
		return "readonly"
	case TokenAliasGoogleCalendar:
		return "calendar"
	case TokenAliasGoogleGmailWrite:
		return "gmail-write"
	}
	return alias
}

// AliasForGrant maps a setup --grant value to the stored token alias.
func AliasForGrant(grant string) (string, error) {
	switch grant {
	case "readonly":
		return TokenAliasGoogleReadonly, nil
	case "calendar":
		return TokenAliasGoogleCalendar, nil
	case "gmail-write":
		return TokenAliasGoogleGmailWrite, nil
	}
	return "", fmt.Errorf("unknown grant %q (want readonly, calendar, or gmail-write)", grant)
}
