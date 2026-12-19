package googleauth

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoadOrEmptyMissingConfig(t *testing.T) {
	testConfig(t)

	cfg, err := LoadOrEmpty()
	if err != nil {
		t.Fatalf("LoadOrEmpty() error = %v", err)
	}
	if cfg == nil || len(cfg.Accounts) != 0 {
		t.Fatalf("LoadOrEmpty() = %+v, want empty config", cfg)
	}
}

func TestSetupGrantValidatesOptions(t *testing.T) {
	testConfig(t)

	tests := []struct {
		name string
		opts SetupOptions
		want string
	}{
		{
			name: "missing account",
			opts: SetupOptions{Grant: "readonly", In: strings.NewReader(""), Out: &bytes.Buffer{}},
			want: "account is required",
		},
		{
			name: "unknown grant",
			opts: SetupOptions{Account: "user@example.com", Grant: "unknown", In: strings.NewReader(""), Out: &bytes.Buffer{}},
			want: "unknown grant",
		},
		{
			name: "missing streams",
			opts: SetupOptions{Account: "user@example.com", Grant: "readonly"},
			want: "setup requires In and Out",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := SetupGrant(tt.opts)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("SetupGrant() error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestSetupGrantReadonlyAlreadyConfigured(t *testing.T) {
	testConfig(t)
	cfg := &Config{}
	acct := cfg.EnsureAccount("user@example.com")
	acct.ClientCredentials = ClientCredentials{ClientID: "id", ClientSecret: "secret"}
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleReadonly,
		AccessToken:  "access",
		RefreshToken: "refresh",
		Expiry:       time.Now().Add(time.Hour),
	})
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	var out bytes.Buffer
	err := SetupGrant(SetupOptions{
		Account: "user@example.com",
		Grant:   "readonly",
		In:      strings.NewReader(""),
		Out:     &out,
	})
	if err != nil {
		t.Fatalf("SetupGrant() error = %v", err)
	}
	if !strings.Contains(out.String(), "already configured") {
		t.Errorf("output = %q, want already-configured message", out.String())
	}

	got, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if token := got.FindAccount("user@example.com").FindToken(TokenAliasGoogleReadonly); token == nil || token.AccessToken != "access" {
		t.Errorf("stored token = %+v, want unchanged token", token)
	}
}

func TestSetupGrantAdditionalAlreadyPresent(t *testing.T) {
	testConfig(t)
	cfg := &Config{}
	acct := cfg.EnsureAccount("user@example.com")
	acct.ClientCredentials = ClientCredentials{ClientID: "id", ClientSecret: "secret"}
	acct.SetToken(TokenEntry{
		Alias:        TokenAliasGoogleCalendar,
		AccessToken:  "calendar-access",
		RefreshToken: "calendar-refresh",
		ExpiresAt:    time.Now().Add(time.Hour),
	})
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	var out bytes.Buffer
	err := SetupGrant(SetupOptions{
		Account: "user@example.com",
		Grant:   "calendar",
		In:      strings.NewReader(""),
		Out:     &out,
	})
	if err != nil {
		t.Fatalf("SetupGrant() error = %v", err)
	}
	if !strings.Contains(out.String(), "already present") {
		t.Errorf("output = %q, want already-present message", out.String())
	}
}

func TestLoadOrEmptyPropagatesInvalidConfig(t *testing.T) {
	testConfig(t)
	if err := os.WriteFile(ConfigPath(), []byte("{"), 0600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}

	_, err := LoadOrEmpty()
	if err == nil {
		t.Fatal("LoadOrEmpty() error = nil, want parse error")
	}
	if errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadOrEmpty() error = %v, want parse error", err)
	}
}

func TestClientMissingConfigIncludesSetupHints(t *testing.T) {
	testConfig(t)
	for _, tc := range []struct {
		alias string
		want  []string
	}{
		{alias: TokenAliasGoogleReadonly, want: []string{"auth-config google setup --grant readonly", "--account user@example.com"}},
		{alias: TokenAliasGoogleCalendar, want: []string{"auth-config google setup --grant readonly", "--grant calendar", "--account user@example.com"}},
	} {
		t.Run(tc.alias, func(t *testing.T) {
			_, err := Client(context.Background(), "user@example.com", tc.alias)
			if err == nil {
				t.Fatal("Client() error = nil, want missing-config error")
			}
			if !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("Client() error = %v, want wrapped fs.ErrNotExist", err)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Client() error = %q, want %q", err, want)
				}
			}
		})
	}
}
