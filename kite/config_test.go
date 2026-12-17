package kite

import (
	"strings"
	"testing"
	"time"
)

func testConfig(t *testing.T) {
	t.Helper()
	SetTestDir(t.TempDir())
	t.Cleanup(func() { SetTestDir("") })
}

func TestSaveLoadConfig(t *testing.T) {
	testConfig(t)
	want := &Config{APIKey: "key", APISecret: "secret", AccessToken: "token"}
	if err := Save(want); err != nil {
		t.Fatalf("Save() = %v", err)
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	if got.APIKey != "key" || got.APISecret != "secret" || got.AccessToken != "token" {
		t.Errorf("Load() = %+v", got)
	}
}

func TestSaveLoadConsoleCookie(t *testing.T) {
	testConfig(t)
	if err := SaveConsoleCookie("public_token=abc; session=xyz"); err != nil {
		t.Fatalf("SaveConsoleCookie() = %v", err)
	}
	if got := LoadConsoleCookie(); got != "public_token=abc; session=xyz" {
		t.Errorf("LoadConsoleCookie() = %q", got)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConsoleCookieUpdated == nil {
		t.Fatal("ConsoleCookieUpdated = nil")
	}
	if !IsConsoleCookieFromToday() {
		t.Error("IsConsoleCookieFromToday() = false")
	}
	if err := SaveConsoleCookie(""); err != nil {
		t.Fatal(err)
	}
	cfg, _ = Load()
	if cfg.ConsoleCookie != "" || cfg.ConsoleCookieUpdated != nil {
		t.Errorf("clear cookie left data: %+v", cfg)
	}
}

func TestIsConsoleCookieFromTodayRejectsOld(t *testing.T) {
	testConfig(t)
	old := time.Now().Add(-48 * time.Hour)
	cfg := &Config{ConsoleCookie: "public_token=abc; session=xyz", ConsoleCookieUpdated: &old}
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	if IsConsoleCookieFromToday() {
		t.Error("IsConsoleCookieFromToday() = true for old cookie")
	}
}

func TestExtractCSRFToken(t *testing.T) {
	if got := ExtractCSRFToken("a=1; public_token=abc123; session=xyz"); got != "abc123" {
		t.Errorf("ExtractCSRFToken() = %q", got)
	}
	if got := ExtractCSRFToken("session=xyz"); got != "" {
		t.Errorf("ExtractCSRFToken() = %q, want empty", got)
	}
	if !strings.Contains(ExtractCSRFToken("public_token = spaced"), "spaced") {
		t.Error("ExtractCSRFToken() did not handle spaces")
	}
}
