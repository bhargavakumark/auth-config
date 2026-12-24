package kite

import (
	"errors"
	"fmt"
	"io"
)

// captureConsoleCookie is a variable so tests can avoid the browser flow.
var captureConsoleCookie = CaptureConsoleCookie

// Check keeps the Kite access token and console cookie usable for the current
// UTC day. Kite has no refresh token, so a stale value is renewed through the
// browser login or capture flow with no stdin fallback: a scheduled check has
// no terminal to type a request token into. Every failure is returned.
func Check(out io.Writer) error {
	cfg, err := Load()
	if err != nil {
		return err
	}
	if cfg.APIKey == "" || cfg.APISecret == "" {
		return fmt.Errorf("missing Kite API key or secret in %s; run 'auth-config kite setup'", ConfigPath())
	}

	var failed []error
	if cfg.AccessTokenFromToday() {
		fmt.Fprintln(out, "ok: kite access token: from today (UTC)")
	} else if _, err := EnsureAccessTokenNoInput(); err != nil {
		fmt.Fprintf(out, "failed: kite access token: %v\n", err)
		failed = append(failed, err)
	} else {
		fmt.Fprintln(out, "ok: kite access token: refreshed")
	}

	if IsConsoleCookieFromToday() {
		fmt.Fprintln(out, "ok: kite console cookie: from today (UTC)")
	} else {
		cookie, err := captureConsoleCookie()
		if err != nil {
			fmt.Fprintf(out, "failed: kite console cookie: %v\n", err)
			failed = append(failed, err)
		} else if err := SaveConsoleCookie(cookie); err != nil {
			fmt.Fprintf(out, "failed: kite console cookie: %v\n", err)
			failed = append(failed, err)
		} else {
			fmt.Fprintln(out, "ok: kite console cookie: refreshed")
		}
	}
	return errors.Join(failed...)
}
