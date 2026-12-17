package googleauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func testConfig(t *testing.T) {
	t.Helper()
	SetTestDir(t.TempDir())
	t.Cleanup(func() { SetTestDir("") })
}

func TestSaveLoadAndFindToken(t *testing.T) {
	testConfig(t)
	cfg := &Config{}
	acct := cfg.EnsureAccount("user@example.com")
	acct.ClientCredentials = ClientCredentials{ClientID: "id", ClientSecret: "secret"}
	now := time.Now()
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleGmailWrite,
		Scopes:       ScopesGoogleGmailWrite,
		CreatedAt:    now,
		AccessToken:  "access",
		RefreshToken: "refresh",
		Expiry:       now.Add(time.Hour),
	})
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() = %v", err)
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	tok := got.FindAccount("user@example.com").FindToken(TokenAliasGoogleGmailWrite)
	if tok == nil {
		t.Fatal("FindToken() = nil")
	}
	if tok.AccessToken != "access" || tok.RefreshToken != "refresh" {
		t.Errorf("token = %+v", tok)
	}
	if tok.NeedsSetup() {
		t.Error("NeedsSetup() = true for refreshable token")
	}
}

func TestClearRefreshTokenOnlyTarget(t *testing.T) {
	testConfig(t)
	cfg := &Config{}
	acct := cfg.EnsureAccount("user@example.com")
	expiry := time.Now().Add(time.Hour)
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleGmailWrite,
		AccessToken:  "access",
		RefreshToken: "refresh",
		Expiry:       expiry,
	})
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleCalendar,
		AccessToken:  "cal-access",
		RefreshToken: "cal-refresh",
	})
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	if err := ClearRefreshToken("user@example.com", TokenAliasGoogleGmailWrite); err != nil {
		t.Fatal(err)
	}
	got, _ := Load()
	a := got.FindAccount("user@example.com")
	gmail := a.FindToken(TokenAliasGoogleGmailWrite)
	if gmail.RefreshToken != "" {
		t.Errorf("refresh token = %q, want empty", gmail.RefreshToken)
	}
	if gmail.AccessToken != "access" || !gmail.Expiry.Equal(expiry) {
		t.Errorf("access token or expiry changed: %+v", gmail)
	}
	cal := a.FindToken(TokenAliasGoogleCalendar)
	if cal.RefreshToken != "cal-refresh" {
		t.Errorf("other token refresh = %q, want kept", cal.RefreshToken)
	}
}

func TestForceRefreshRejectedClearsOnlyRefreshToken(t *testing.T) {
	testConfig(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"invalid_grant","error_description":"bad grant"}`))
	}))
	defer srv.Close()

	cfg := &Config{}
	acct := cfg.EnsureAccount("user@example.com")
	acct.ClientCredentials = ClientCredentials{
		ClientID:     "id",
		ClientSecret: "secret",
		AuthURI:      srv.URL,
		TokenURI:     srv.URL,
	}
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleGmailWrite,
		Scopes:       ScopesGoogleGmailWrite,
		AccessToken:  "access",
		RefreshToken: "refresh",
		Expiry:       time.Now().Add(time.Hour),
	})
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	_, err := ForceRefresh(context.Background(), "user@example.com", TokenAliasGoogleGmailWrite)
	if !IsAuthError(err) {
		t.Fatalf("ForceRefresh() err = %v, want auth error", err)
	}
	got, _ := Load()
	tok := got.FindAccount("user@example.com").FindToken(TokenAliasGoogleGmailWrite)
	if tok.RefreshToken != "" {
		t.Errorf("refresh token = %q, want cleared", tok.RefreshToken)
	}
	if tok.AccessToken != "access" {
		t.Errorf("access token = %q, want preserved", tok.AccessToken)
	}
}

func TestForceRefreshNetworkErrorKeepsRefreshToken(t *testing.T) {
	testConfig(t)
	cfg := &Config{}
	acct := cfg.EnsureAccount("user@example.com")
	acct.ClientCredentials = ClientCredentials{
		ClientID:     "id",
		ClientSecret: "secret",
		TokenURI:     "http://127.0.0.1:1/token",
	}
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleGmailWrite,
		Scopes:       ScopesGoogleGmailWrite,
		AccessToken:  "access",
		RefreshToken: "refresh",
		Expiry:       time.Now().Add(time.Hour),
	})
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	_, err := ForceRefresh(context.Background(), "user@example.com", TokenAliasGoogleGmailWrite)
	if err == nil {
		t.Fatal("ForceRefresh() err = nil, want network error")
	}
	if IsAuthError(err) {
		t.Errorf("IsAuthError() = true for network error: %v", err)
	}
	got, _ := Load()
	if tok := got.FindAccount("user@example.com").FindToken(TokenAliasGoogleGmailWrite); tok.RefreshToken != "refresh" {
		t.Errorf("refresh token = %q, want kept", tok.RefreshToken)
	}
}

func TestForceRefreshSuccessSavesAccessToken(t *testing.T) {
	testConfig(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"access_token":"new-access","token_type":"Bearer","expires_in":3600}`))
	}))
	defer srv.Close()

	cfg := &Config{}
	acct := cfg.EnsureAccount("user@example.com")
	acct.ClientCredentials = ClientCredentials{
		ClientID:     "id",
		ClientSecret: "secret",
		TokenURI:     srv.URL,
	}
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleGmailWrite,
		Scopes:       ScopesGoogleGmailWrite,
		AccessToken:  "old",
		RefreshToken: "refresh",
		Expiry:       time.Now().Add(time.Hour),
	})
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	tok, err := ForceRefresh(context.Background(), "user@example.com", TokenAliasGoogleGmailWrite)
	if err != nil {
		t.Fatalf("ForceRefresh() = %v", err)
	}
	if tok.AccessToken != "new-access" || tok.RefreshToken != "refresh" {
		t.Errorf("token = %+v", tok)
	}
}

func TestRefreshRejectCodes(t *testing.T) {
	if _, ok := refreshRejectCode(errors.New("network")); ok {
		t.Error("network error classified as rejection")
	}
	for _, code := range []string{"invalid_grant", "invalid_client", "unauthorized_client", "deleted_client"} {
		err := &oauth2.RetrieveError{ErrorCode: code}
		if c, ok := refreshRejectCode(err); !ok || c != code {
			t.Errorf("refreshRejectCode(%q) = %q, %v", code, c, ok)
		}
	}
}
