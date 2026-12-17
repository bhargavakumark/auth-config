package kite

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

func TestEnsureAccessTokenUsesTodayToken(t *testing.T) {
	testConfig(t)
	now := time.Now()
	cfg := &Config{
		APIKey:             "test_key",
		APISecret:          "test_secret",
		AccessToken:        "today_token",
		AccessTokenUpdated: &now,
	}
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	got, err := EnsureAccessToken()
	if err != nil {
		t.Fatalf("EnsureAccessToken() error = %v", err)
	}
	if got != "today_token" {
		t.Errorf("EnsureAccessToken() = %q, want %q", got, "today_token")
	}
}

func TestEnsureAccessTokenMissingConfigIncludesSetup(t *testing.T) {
	testConfig(t)
	os.Remove(ConfigPath())

	_, err := EnsureAccessToken()
	if err == nil {
		t.Fatal("EnsureAccessToken() expected error for missing config")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("EnsureAccessToken() error does not wrap fs.ErrNotExist: %v", err)
	}
	if !strings.Contains(err.Error(), "auth-config kite setup") {
		t.Errorf("EnsureAccessToken() error = %q, want setup command", err)
	}
}

func TestEnsureAccessTokenMissingCredentialsIncludesSetup(t *testing.T) {
	testConfig(t)
	if err := Save(&Config{}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	_, err := EnsureAccessToken()
	if err == nil {
		t.Fatal("EnsureAccessToken() expected error for missing credentials")
	}
	if !strings.Contains(err.Error(), "auth-config kite setup") {
		t.Errorf("EnsureAccessToken() error = %q, want setup command", err)
	}
}

func TestEnsureAccessTokenRegeneratesStaleToken(t *testing.T) {
	testConfig(t)
	oldTokenTime := time.Now().Add(-48 * time.Hour)
	oldCookieTime := time.Now().Add(-time.Hour)
	cfg := &Config{
		APIKey:               "test_key",
		APISecret:            "test_secret",
		AccessToken:          "stale_token",
		AccessTokenUpdated:   &oldTokenTime,
		ConsoleCookie:        "public_token=abc; session=xyz",
		ConsoleCookieUpdated: &oldCookieTime,
	}
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	originalGenerator := generateAccessToken
	t.Cleanup(func() { generateAccessToken = originalGenerator })
	generateAccessToken = func(apiKey, apiSecret string) (string, error) {
		if apiKey != "test_key" || apiSecret != "test_secret" {
			return "", fmt.Errorf("unexpected credentials %q/%q", apiKey, apiSecret)
		}
		return "fresh_token", nil
	}

	got, err := EnsureAccessToken()
	if err != nil {
		t.Fatalf("EnsureAccessToken() error = %v", err)
	}
	if got != "fresh_token" {
		t.Errorf("EnsureAccessToken() = %q, want %q", got, "fresh_token")
	}

	updated, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if updated.AccessToken != "fresh_token" {
		t.Errorf("AccessToken = %q, want %q", updated.AccessToken, "fresh_token")
	}
	if !updated.AccessTokenFromToday() {
		t.Error("AccessTokenUpdated was not stamped for today")
	}
	if updated.APIKey != "test_key" || updated.APISecret != "test_secret" {
		t.Errorf("credentials changed: api_key=%q api_secret=%q", updated.APIKey, updated.APISecret)
	}
	if updated.ConsoleCookie != "public_token=abc; session=xyz" || updated.ConsoleCookieUpdated == nil {
		t.Errorf("console cookie was not preserved: %+v", updated)
	}
}

func TestEnsureAccessTokenGenerateErrorPropagates(t *testing.T) {
	testConfig(t)
	oldTokenTime := time.Now().Add(-48 * time.Hour)
	cfg := &Config{
		APIKey:             "test_key",
		APISecret:          "test_secret",
		AccessToken:        "stale_token",
		AccessTokenUpdated: &oldTokenTime,
	}
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	originalGenerator := generateAccessToken
	t.Cleanup(func() { generateAccessToken = originalGenerator })
	generateAccessToken = func(apiKey, apiSecret string) (string, error) {
		return "", errors.New("login failed")
	}

	_, err := EnsureAccessToken()
	if err == nil {
		t.Fatal("EnsureAccessToken() expected error")
	}
	if !strings.Contains(err.Error(), "login failed") {
		t.Errorf("EnsureAccessToken() error = %q, want login failure", err)
	}

	updated, loadErr := Load()
	if loadErr != nil {
		t.Fatalf("Load() error = %v", loadErr)
	}
	if updated.AccessToken != "stale_token" {
		t.Errorf("AccessToken changed after failed generation: %q", updated.AccessToken)
	}
}
