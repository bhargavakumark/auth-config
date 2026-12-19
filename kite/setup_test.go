package kite

import (
	"bytes"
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
	if cfg == nil || cfg.APIKey != "" || cfg.APISecret != "" || cfg.AccessToken != "" || cfg.ConsoleCookie != "" {
		t.Fatalf("LoadOrEmpty() = %+v, want empty config", cfg)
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

func TestSetupValidatesStreamsAndCookieFlags(t *testing.T) {
	testConfig(t)
	tests := []struct {
		name string
		opts SetupOptions
		want string
	}{
		{name: "missing streams", opts: SetupOptions{}, want: "setup requires In and Out"},
		{name: "conflicting cookie flags", opts: SetupOptions{In: strings.NewReader(""), Out: &bytes.Buffer{}, SetConsoleCookie: true, NoConsoleCapture: true}, want: "cannot be used together"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Setup(tt.opts)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Setup() error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestSetupConsoleCookieFromStdinAndClears(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{name: "save", in: "public_token=abc; session=xyz\n", want: "public_token=abc; session=xyz"},
		{name: "clear", in: " \n", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testConfig(t)
			var out bytes.Buffer
			err := Setup(SetupOptions{
				SetConsoleCookie: true,
				ConsoleCookie:    "-",
				In:               strings.NewReader(tc.in),
				Out:              &out,
			})
			if err != nil {
				t.Fatalf("Setup() error = %v", err)
			}
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.ConsoleCookie != tc.want {
				t.Errorf("ConsoleCookie = %q, want %q", cfg.ConsoleCookie, tc.want)
			}
			if tc.want == "" && cfg.ConsoleCookieUpdated != nil {
				t.Errorf("ConsoleCookieUpdated = %v, want nil after clear", cfg.ConsoleCookieUpdated)
			}
			if tc.want != "" && cfg.ConsoleCookieUpdated == nil {
				t.Error("ConsoleCookieUpdated = nil after save")
			}
			if !strings.Contains(out.String(), "Console cookie") {
				t.Errorf("output = %q, want cookie status", out.String())
			}
		})
	}
}

func TestSetupCredentialsSkipsCurrentToken(t *testing.T) {
	testConfig(t)
	now := time.Now()
	cfg := &Config{APIKey: "key", APISecret: "secret", AccessToken: "today", AccessTokenUpdated: &now}
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	var out bytes.Buffer
	if err := SetupCredentials(SetupOptions{In: strings.NewReader(""), Out: &out}); err != nil {
		t.Fatalf("SetupCredentials() error = %v", err)
	}
	if !strings.Contains(out.String(), "already configured") {
		t.Errorf("output = %q, want already-configured message", out.String())
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.AccessToken != "today" {
		t.Errorf("AccessToken = %q, want unchanged token", got.AccessToken)
	}
}

func TestSetupConsoleCookieFlowManualPaste(t *testing.T) {
	testConfig(t)
	var out bytes.Buffer
	err := SetupConsoleCookieFlow(SetupOptions{
		NoConsoleCapture: true,
		In:               strings.NewReader("header=one\nheader=two\n\n"),
		Out:              &out,
	})
	if err != nil {
		t.Fatalf("SetupConsoleCookieFlow() error = %v", err)
	}
	if got := LoadConsoleCookie(); got != "header=oneheader=two" {
		t.Errorf("LoadConsoleCookie() = %q, want concatenated lines", got)
	}
}

func TestSetupConsoleCookieFlowManualPasteKeepsFinalLineAtEOF(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{name: "single line", in: "header=one", want: "header=one"},
		{name: "multiple lines", in: "header=one\nheader=two", want: "header=oneheader=two"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testConfig(t)
			var out bytes.Buffer
			err := SetupConsoleCookieFlow(SetupOptions{
				NoConsoleCapture: true,
				In:               strings.NewReader(tc.in),
				Out:              &out,
			})
			if err != nil {
				t.Fatalf("SetupConsoleCookieFlow() error = %v", err)
			}
			if got := LoadConsoleCookie(); got != tc.want {
				t.Errorf("LoadConsoleCookie() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoadMissingConfigIncludesSetupHint(t *testing.T) {
	testConfig(t)
	_, err := Load()
	if err == nil {
		t.Fatal("Load() error = nil, want missing-config error")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load() error = %v, want wrapped fs.ErrNotExist", err)
	}
	if !strings.Contains(err.Error(), "auth-config kite setup") {
		t.Errorf("Load() error = %q, want setup command", err)
	}
}
