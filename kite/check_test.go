package kite

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func staleFixture(t *testing.T, tokenFromToday, cookieFromToday bool) {
	t.Helper()
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	cfg := &Config{APIKey: "key", APISecret: "secret"}
	if tokenFromToday {
		cfg.AccessToken = "today-token"
		cfg.AccessTokenUpdated = &now
	} else {
		cfg.AccessToken = "old-token"
		cfg.AccessTokenUpdated = &old
	}
	if cookieFromToday {
		cfg.ConsoleCookie = "public_token=t; csrf=t"
		cfg.ConsoleCookieUpdated = &now
	} else {
		cfg.ConsoleCookie = "public_token=o; csrf=o"
		cfg.ConsoleCookieUpdated = &old
	}
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestCheckKiteBothFreshMakesNoFlows(t *testing.T) {
	testConfig(t)
	staleFixture(t, true, true)

	origLogin, origCapture := generateAccessTokenNoInput, captureConsoleCookie
	t.Cleanup(func() {
		generateAccessTokenNoInput = origLogin
		captureConsoleCookie = origCapture
	})
	generateAccessTokenNoInput = func(apiKey, apiSecret string) (string, error) {
		t.Error("login flow called for a token from today")
		return "", errors.New("unexpected login")
	}
	captureConsoleCookie = func() (string, error) {
		t.Error("cookie capture called for a cookie from today")
		return "", errors.New("unexpected capture")
	}

	var out bytes.Buffer
	if err := Check(&out); err != nil {
		t.Fatalf("Check() = %v", err)
	}
	if !strings.Contains(out.String(), "ok: kite access token") || !strings.Contains(out.String(), "ok: kite console cookie") {
		t.Errorf("output = %q, want ok lines for token and cookie", out.String())
	}
}

func TestCheckKiteStaleTokenRefreshes(t *testing.T) {
	testConfig(t)
	staleFixture(t, false, true)

	origLogin, origCapture := generateAccessTokenNoInput, captureConsoleCookie
	t.Cleanup(func() {
		generateAccessTokenNoInput = origLogin
		captureConsoleCookie = origCapture
	})
	generateAccessTokenNoInput = func(apiKey, apiSecret string) (string, error) {
		if apiKey != "key" || apiSecret != "secret" {
			t.Errorf("login called with %q/%q, want stored credentials", apiKey, apiSecret)
		}
		return "new-token", nil
	}
	captureConsoleCookie = func() (string, error) {
		t.Error("cookie capture called for a cookie from today")
		return "", errors.New("unexpected capture")
	}

	var out bytes.Buffer
	if err := Check(&out); err != nil {
		t.Fatalf("Check() = %v", err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AccessToken != "new-token" || !cfg.AccessTokenFromToday() {
		t.Errorf("AccessToken = %q updated today = %v, want new-token from today", cfg.AccessToken, cfg.AccessTokenFromToday())
	}
	if !strings.Contains(out.String(), "ok: kite access token: refreshed") {
		t.Errorf("output = %q, want refreshed token line", out.String())
	}
}

func TestCheckKiteStaleCookieCaptures(t *testing.T) {
	testConfig(t)
	staleFixture(t, true, false)

	origLogin, origCapture := generateAccessTokenNoInput, captureConsoleCookie
	t.Cleanup(func() {
		generateAccessTokenNoInput = origLogin
		captureConsoleCookie = origCapture
	})
	generateAccessTokenNoInput = func(apiKey, apiSecret string) (string, error) {
		t.Error("login flow called for a token from today")
		return "", errors.New("unexpected login")
	}
	captureConsoleCookie = func() (string, error) {
		return "public_token=n; csrf=n", nil
	}

	var out bytes.Buffer
	if err := Check(&out); err != nil {
		t.Fatalf("Check() = %v", err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConsoleCookie != "public_token=n; csrf=n" || !IsConsoleCookieFromToday() {
		t.Errorf("ConsoleCookie = %q from today = %v, want captured cookie from today", cfg.ConsoleCookie, IsConsoleCookieFromToday())
	}
	if !strings.Contains(out.String(), "ok: kite console cookie: refreshed") {
		t.Errorf("output = %q, want refreshed cookie line", out.String())
	}
}

func TestCheckKiteFailuresAreReturned(t *testing.T) {
	testConfig(t)
	staleFixture(t, false, false)

	origLogin, origCapture := generateAccessTokenNoInput, captureConsoleCookie
	t.Cleanup(func() {
		generateAccessTokenNoInput = origLogin
		captureConsoleCookie = origCapture
	})
	generateAccessTokenNoInput = func(apiKey, apiSecret string) (string, error) {
		return "", errors.New("authorization timeout")
	}
	captureConsoleCookie = func() (string, error) {
		return "", errors.New("capture timeout")
	}

	var out bytes.Buffer
	err := Check(&out)
	if err == nil {
		t.Fatal("Check() = nil, want error when both flows fail")
	}
	for _, want := range []string{"authorization timeout", "capture timeout"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want %q", err.Error(), want)
		}
	}
}

func TestEnsureAccessTokenNoInputUsesNoInputFlow(t *testing.T) {
	testConfig(t)
	old := time.Now().Add(-48 * time.Hour)
	if err := Save(&Config{APIKey: "key", APISecret: "secret", AccessToken: "old", AccessTokenUpdated: &old}); err != nil {
		t.Fatal(err)
	}

	origLogin, origNoInput := generateAccessToken, generateAccessTokenNoInput
	t.Cleanup(func() {
		generateAccessToken = origLogin
		generateAccessTokenNoInput = origNoInput
	})
	generateAccessToken = func(apiKey, apiSecret string) (string, error) {
		t.Error("manual-fallback login flow called, want no-input flow")
		return "", errors.New("unexpected login")
	}
	generateAccessTokenNoInput = func(apiKey, apiSecret string) (string, error) {
		return "no-input-token", nil
	}

	got, err := EnsureAccessTokenNoInput()
	if err != nil {
		t.Fatalf("EnsureAccessTokenNoInput() = %v", err)
	}
	if got != "no-input-token" {
		t.Errorf("EnsureAccessTokenNoInput() = %q, want no-input-token", got)
	}
}
