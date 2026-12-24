package googleauth

import (
	"context"
	"fmt"
	"io"
	"time"
)

// RefreshWindow is how close to expiry a token must be for Check to refresh
// it. Google access tokens live an hour, so every check refreshes every grant:
// that is what catches a revoked refresh token before a scheduled job trips
// over it. A refresh rejection is the only reason to open the browser, because
// Google gives no advance warning of a refresh token it will reject.
const RefreshWindow = 60 * time.Hour

// CheckOptions configures Check.
type CheckOptions struct {
	In  io.Reader
	Out io.Writer
	// Setup runs the interactive consent flow. Nil uses SetupGrant.
	Setup func(SetupOptions) error
}

// Check refreshes every Google token that is due, then re-consents the tokens
// Google rejected. Tokens whose refresh fails for a reason other than a
// rejection (network, 5xx) stop the check at once and keep their refresh token.
// Any token that still fails after the re-consent attempt makes Check return
// an error.
func Check(ctx context.Context, opts CheckOptions) error {
	if opts.In == nil || opts.Out == nil {
		return fmt.Errorf("check requires In and Out")
	}
	setup := opts.Setup
	if setup == nil {
		setup = SetupGrant
	}
	cfg, err := Load()
	if err != nil {
		return err
	}

	type failure struct {
		account string
		alias   string
		err     error
	}
	var failed []failure

	for _, acct := range cfg.Accounts {
		for _, tok := range acct.Tokens {
			alias := tok.Alias
			if tok.RefreshToken == "" || tok.NeedsSetup() {
				err := fmt.Errorf("%s token for %q has no usable refresh token; run 'auth-config google setup --grant %s --account %s'", alias, acct.Account, GrantForAlias(alias), acct.Account)
				fmt.Fprintf(opts.Out, "failed: %s %s: %v\n", acct.Account, alias, err)
				failed = append(failed, failure{acct.Account, alias, err})
				continue
			}
			if !tok.Expiry.IsZero() && time.Until(tok.Expiry) > RefreshWindow {
				fmt.Fprintf(opts.Out, "ok: %s %s: not due, access expires %s\n", acct.Account, alias, tok.Expiry.Format(time.RFC3339))
				continue
			}
			fresh, err := ForceRefresh(ctx, acct.Account, alias)
			if err != nil {
				if !IsAuthError(err) {
					return fmt.Errorf("%s %s: %w", acct.Account, alias, err)
				}
				fmt.Fprintf(opts.Out, "failed: %s %s: %v\n", acct.Account, alias, err)
				failed = append(failed, failure{acct.Account, alias, err})
				continue
			}
			fmt.Fprintf(opts.Out, "ok: %s %s: refreshed, access expires %s\n", acct.Account, alias, fresh.Expiry.Format(time.RFC3339))
		}
	}

	var remaining []string
	for _, f := range failed {
		grant := GrantForAlias(f.alias)
		if _, err := AliasForGrant(grant); err != nil {
			fmt.Fprintf(opts.Out, "failed: %s %s: cannot re-consent stored alias: %v\n", f.account, f.alias, err)
			remaining = append(remaining, f.alias)
			continue
		}
		fmt.Fprintf(opts.Out, "reauthorizing: %s %s (auth-config google setup --grant %s --account %s)\n", f.account, f.alias, grant, f.account)
		if err := setup(SetupOptions{
			Account: f.account,
			Grant:   grant,
			Force:   true,
			In:      opts.In,
			Out:     opts.Out,
		}); err != nil {
			fmt.Fprintf(opts.Out, "failed: %s %s: refresh error: %v; re-consent error: %v\n", f.account, f.alias, f.err, err)
			remaining = append(remaining, f.alias)
			continue
		}
		fresh, err := ForceRefresh(ctx, f.account, f.alias)
		if err != nil {
			fmt.Fprintf(opts.Out, "failed: %s %s: re-consented but refresh failed: %v\n", f.account, f.alias, err)
			remaining = append(remaining, f.alias)
			continue
		}
		fmt.Fprintf(opts.Out, "ok: %s %s: reauthorized, access expires %s\n", f.account, f.alias, fresh.Expiry.Format(time.RFC3339))
	}
	if len(remaining) > 0 {
		return fmt.Errorf("google credentials still failing: %v", remaining)
	}
	return nil
}
