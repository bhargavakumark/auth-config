package googleauth

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// googleCheckFixture writes a one-account config with one gmail-write token
// pointing at the given token endpoint.
func googleCheckFixture(t *testing.T, tokenURL string, expiry time.Time, refresh string) {
	t.Helper()
	cfg := &Config{}
	acct := cfg.EnsureAccount("user@example.com")
	acct.ClientCredentials = ClientCredentials{
		ClientID:     "id",
		ClientSecret: "secret",
		AuthURI:      tokenURL,
		TokenURI:     tokenURL,
	}
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleGmailWrite,
		Scopes:       ScopesGoogleGmailWrite,
		AccessToken:  "old-access",
		RefreshToken: refresh,
		Expiry:       expiry,
	})
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() = %v", err)
	}
}

func tokenEndpoint(t *testing.T, handler func(refresh string) (int, string)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm() = %v", err)
		}
		code, body := handler(r.PostForm.Get("refresh_token"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCheckNotDueSkipsRefresh(t *testing.T) {
	testConfig(t)
	srv := tokenEndpoint(t, func(refresh string) (int, string) {
		t.Errorf("token endpoint called for %q, want no call", refresh)
		return http.StatusBadRequest, `{"error":"invalid_grant"}`
	})
	googleCheckFixture(t, srv.URL, time.Now().Add(100*time.Hour), "refresh-1")

	var out bytes.Buffer
	if err := Check(context.Background(), CheckOptions{In: strings.NewReader(""), Out: &out}); err != nil {
		t.Fatalf("Check() = %v", err)
	}
	if !strings.Contains(out.String(), "not due") {
		t.Errorf("output = %q, want not due line", out.String())
	}
}

func TestCheckDueRefreshesAndSaves(t *testing.T) {
	testConfig(t)
	srv := tokenEndpoint(t, func(refresh string) (int, string) {
		return http.StatusOK, `{"access_token":"new-access","token_type":"Bearer","expires_in":3600}`
	})
	googleCheckFixture(t, srv.URL, time.Now().Add(30*time.Minute), "refresh-1")

	var out bytes.Buffer
	if err := Check(context.Background(), CheckOptions{In: strings.NewReader(""), Out: &out}); err != nil {
		t.Fatalf("Check() = %v", err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	tok := cfg.FindAccount("user@example.com").FindToken(TokenAliasGoogleGmailWrite)
	if tok.AccessToken != "new-access" {
		t.Errorf("AccessToken = %q, want new-access", tok.AccessToken)
	}
	if !tok.Expiry.After(time.Now()) {
		t.Errorf("Expiry = %v, want in the future", tok.Expiry)
	}
	if !strings.Contains(out.String(), "refreshed") {
		t.Errorf("output = %q, want refreshed line", out.String())
	}
}

func TestCheckZeroExpiryIsDue(t *testing.T) {
	testConfig(t)
	srv := tokenEndpoint(t, func(refresh string) (int, string) {
		return http.StatusOK, `{"access_token":"new-access","token_type":"Bearer","expires_in":3600}`
	})
	googleCheckFixture(t, srv.URL, time.Time{}, "refresh-1")

	var out bytes.Buffer
	if err := Check(context.Background(), CheckOptions{In: strings.NewReader(""), Out: &out}); err != nil {
		t.Fatalf("Check() = %v", err)
	}
	if !strings.Contains(out.String(), "refreshed") {
		t.Errorf("output = %q, want refreshed line", out.String())
	}
}

func TestCheckAuthRejectionReconsents(t *testing.T) {
	testConfig(t)
	srv := tokenEndpoint(t, func(refresh string) (int, string) {
		if refresh == "refresh-new" {
			return http.StatusOK, `{"access_token":"reauthorized-access","token_type":"Bearer","expires_in":3600}`
		}
		return http.StatusBadRequest, `{"error":"invalid_grant","error_description":"bad grant"}`
	})
	googleCheckFixture(t, srv.URL, time.Now().Add(30*time.Minute), "refresh-old")

	var setupOpts []SetupOptions
	var out bytes.Buffer
	err := Check(context.Background(), CheckOptions{
		In:  strings.NewReader(""),
		Out: &out,
		Setup: func(opts SetupOptions) error {
			setupOpts = append(setupOpts, opts)
			cfg, err := Load()
			if err != nil {
				return err
			}
			acct := cfg.FindAccount("user@example.com")
			tok := acct.FindToken(TokenAliasGoogleGmailWrite)
			tok.RefreshToken = "refresh-new"
			tok.AccessToken = "stale"
			return Save(cfg)
		},
	})
	if err != nil {
		t.Fatalf("Check() = %v, output = %q", err, out.String())
	}
	if len(setupOpts) != 1 {
		t.Fatalf("setup calls = %d, want 1", len(setupOpts))
	}
	got := setupOpts[0]
	if got.Account != "user@example.com" || got.Grant != "gmail-write" || !got.Force {
		t.Errorf("setup opts = %+v, want account user@example.com grant gmail-write force true", got)
	}
	if !strings.Contains(out.String(), "reauthorizing: user@example.com gmail-write (auth-config google setup --grant gmail-write --account user@example.com)") {
		t.Errorf("output = %q, want reauthorizing line", out.String())
	}
	if !strings.Contains(out.String(), "reauthorized") {
		t.Errorf("output = %q, want reauthorized line", out.String())
	}
}

func TestCheckSetupFailureKeepsRefreshError(t *testing.T) {
	testConfig(t)
	srv := tokenEndpoint(t, func(refresh string) (int, string) {
		return http.StatusBadRequest, `{"error":"invalid_grant","error_description":"bad grant"}`
	})
	googleCheckFixture(t, srv.URL, time.Now().Add(30*time.Minute), "refresh-old")

	var out bytes.Buffer
	err := Check(context.Background(), CheckOptions{
		In:  strings.NewReader(""),
		Out: &out,
		Setup: func(opts SetupOptions) error {
			return errors.New("authorization timeout")
		},
	})
	if err == nil {
		t.Fatal("Check() = nil, want error")
	}
	if !strings.Contains(out.String(), "invalid_grant") {
		t.Errorf("output = %q, want original refresh error text", out.String())
	}
	if !strings.Contains(out.String(), "authorization timeout") {
		t.Errorf("output = %q, want re-consent error text", out.String())
	}
}

func TestCheckMissingRefreshTokenReconsents(t *testing.T) {
	testConfig(t)
	srv := tokenEndpoint(t, func(refresh string) (int, string) {
		t.Errorf("token endpoint called with %q, want no refresh call", refresh)
		return http.StatusBadRequest, `{"error":"invalid_grant"}`
	})
	googleCheckFixture(t, srv.URL, time.Now().Add(30*time.Minute), "")

	var setupCalls int
	var out bytes.Buffer
	_ = Check(context.Background(), CheckOptions{
		In:  strings.NewReader(""),
		Out: &out,
		Setup: func(opts SetupOptions) error {
			setupCalls++
			return errors.New("no browser")
		},
	})
	if setupCalls != 1 {
		t.Errorf("setup calls = %d, want 1", setupCalls)
	}
	if !strings.Contains(out.String(), "no usable refresh token") {
		t.Errorf("output = %q, want no usable refresh token line", out.String())
	}
}

func TestCheckServerErrorStopsWithoutSetup(t *testing.T) {
	testConfig(t)
	srv := tokenEndpoint(t, func(refresh string) (int, string) {
		return http.StatusInternalServerError, `{"error":"server_error"}`
	})
	googleCheckFixture(t, srv.URL, time.Now().Add(30*time.Minute), "refresh-old")

	var setupCalls int
	var out bytes.Buffer
	err := Check(context.Background(), CheckOptions{
		In:  strings.NewReader(""),
		Out: &out,
		Setup: func(opts SetupOptions) error {
			setupCalls++
			return nil
		},
	})
	if err == nil {
		t.Fatal("Check() = nil, want error for server error")
	}
	if setupCalls != 0 {
		t.Errorf("setup calls = %d, want 0 on non-auth error", setupCalls)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if tok := cfg.FindAccount("user@example.com").FindToken(TokenAliasGoogleGmailWrite); tok.RefreshToken != "refresh-old" {
		t.Errorf("RefreshToken = %q, want refresh-old kept", tok.RefreshToken)
	}
}
