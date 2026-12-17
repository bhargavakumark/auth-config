package kite

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// plantConsoleCookie saves a console cookie and then forces its timestamp to
// age before now, so the staleness logic can be exercised without waiting.
func plantConsoleCookie(t *testing.T, cookie string, age time.Duration) {
	t.Helper()
	if err := SaveConsoleCookie(cookie); err != nil {
		t.Fatalf("SaveConsoleCookie() error = %v", err)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	updated := time.Now().Add(-age)
	cfg.ConsoleCookieUpdated = &updated
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
}

// setConsoleCookieTimestamp writes an explicit timestamp onto the stored config.
func setConsoleCookieTimestamp(t *testing.T, updated *time.Time, cookie string) {
	t.Helper()
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	cfg.ConsoleCookie = cookie
	cfg.ConsoleCookieUpdated = updated
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
}

func TestSaveConsoleCookie(t *testing.T) {
	testConfig(t)
	t.Run("saves value and stamps the time", func(t *testing.T) {
		os.Remove(ConfigPath())
		defer os.Remove(ConfigPath())

		if err := SaveConsoleCookie("public_token=abc123"); err != nil {
			t.Fatalf("SaveConsoleCookie() error = %v", err)
		}

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.ConsoleCookie != "public_token=abc123" {
			t.Errorf("console_cookie = %q, want %q", cfg.ConsoleCookie, "public_token=abc123")
		}
		if cfg.ConsoleCookieUpdated == nil {
			t.Fatal("console_cookie_updated_at was not set")
		}
		if delta := time.Since(*cfg.ConsoleCookieUpdated); delta > time.Minute || delta < -time.Minute {
			t.Errorf("timestamp %v is not recent (delta %v)", cfg.ConsoleCookieUpdated, delta)
		}
	})

	t.Run("empty value clears value and timestamp", func(t *testing.T) {
		plantConsoleCookie(t, "public_token=abc123", 0)
		defer os.Remove(ConfigPath())

		if err := SaveConsoleCookie(""); err != nil {
			t.Fatalf("SaveConsoleCookie(\"\") error = %v", err)
		}

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.ConsoleCookie != "" {
			t.Errorf("console_cookie = %q, want empty", cfg.ConsoleCookie)
		}
		if cfg.ConsoleCookieUpdated != nil {
			t.Errorf("console_cookie_updated_at = %v, want nil", cfg.ConsoleCookieUpdated)
		}
	})

	t.Run("preserves unrelated credentials", func(t *testing.T) {
		cfg := &Config{APIKey: "test_key", APISecret: "test_secret", AccessToken: "access_token"}
		if err := Save(cfg); err != nil {
			t.Fatalf("Save() error = %v", err)
		}

		if err := SaveConsoleCookie("public_token=abc123"); err != nil {
			t.Fatalf("SaveConsoleCookie() error = %v", err)
		}

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.APIKey != "test_key" || cfg.APISecret != "test_secret" || cfg.AccessToken != "access_token" {
			t.Errorf("credentials not preserved: api_key=%q api_secret=%q access_token=%q",
				cfg.APIKey, cfg.APISecret, cfg.AccessToken)
		}
	})

	t.Run("creates config when missing", func(t *testing.T) {
		os.Remove(ConfigPath())
		defer os.Remove(ConfigPath())

		if err := SaveConsoleCookie("public_token=orphan"); err != nil {
			t.Fatalf("SaveConsoleCookie() error = %v", err)
		}

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.ConsoleCookie != "public_token=orphan" {
			t.Errorf("console_cookie = %q, want %q", cfg.ConsoleCookie, "public_token=orphan")
		}
	})
}

func TestLoadConsoleCookie(t *testing.T) {
	testConfig(t)
	t.Run("returns stored cookie", func(t *testing.T) {
		os.Remove(ConfigPath())
		defer os.Remove(ConfigPath())

		if err := SaveConsoleCookie("public_token=abc123"); err != nil {
			t.Fatalf("SaveConsoleCookie() error = %v", err)
		}

		if got := LoadConsoleCookie(); got != "public_token=abc123" {
			t.Errorf("LoadConsoleCookie() = %q, want %q", got, "public_token=abc123")
		}
	})

	t.Run("unset cookie returns empty", func(t *testing.T) {
		cfg := &Config{APIKey: "test_key", APISecret: "test_secret"}
		if err := Save(cfg); err != nil {
			t.Fatalf("Save() error = %v", err)
		}

		if got := LoadConsoleCookie(); got != "" {
			t.Errorf("LoadConsoleCookie() = %q, want empty", got)
		}
	})

	t.Run("missing config returns empty", func(t *testing.T) {
		os.Remove(ConfigPath())

		if got := LoadConsoleCookie(); got != "" {
			t.Errorf("LoadConsoleCookie() = %q, want empty", got)
		}
	})
}

func TestIsConsoleCookieFromToday(t *testing.T) {
	testConfig(t)
	tests := []struct {
		name  string
		setup func(t *testing.T)
		want  bool
	}{
		{
			name: "no config file",
			setup: func(t *testing.T) {
				os.Remove(ConfigPath())
			},
			want: false,
		},
		{
			name: "cookie with no timestamp",
			setup: func(t *testing.T) {
				plantConsoleCookie(t, "public_token=abc", 0)
				setConsoleCookieTimestamp(t, nil, "public_token=abc")
			},
			want: false,
		},
		{
			name: "cookie captured today",
			setup: func(t *testing.T) {
				plantConsoleCookie(t, "public_token=abc", 0)
			},
			want: true,
		},
		{
			name: "cookie captured yesterday",
			setup: func(t *testing.T) {
				plantConsoleCookie(t, "public_token=abc", 24*time.Hour)
			},
			want: false,
		},
		{
			name: "fresh timestamp but empty cookie",
			setup: func(t *testing.T) {
				plantConsoleCookie(t, "public_token=abc", 0)
				now := time.Now()
				setConsoleCookieTimestamp(t, &now, "")
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setup(t)
			defer os.Remove(ConfigPath())

			if got := IsConsoleCookieFromToday(); got != tt.want {
				t.Errorf("IsConsoleCookieFromToday() = %v, want %v", got, tt.want)
			}
		})
	}
}

// failCaptureBind makes the capture server's bind fail for the duration of the
// test, so CaptureConsoleCookie errors out instead of opening a browser. It
// swaps the listen hook rather than occupying a real port, since the capture
// port is chosen by the kernel on macOS.
func failCaptureBind(t *testing.T) {
	t.Helper()
	original := consoleCaptureListen
	consoleCaptureListen = func() (net.Listener, error) {
		return nil, fmt.Errorf("listen tcp: bind: address already in use")
	}
	t.Cleanup(func() { consoleCaptureListen = original })
}

func TestCaptureConsoleCookieBindFailure(t *testing.T) {
	testConfig(t)
	failCaptureBind(t)

	_, err := CaptureConsoleCookie()
	if err == nil {
		t.Fatal("CaptureConsoleCookie() expected an error when the port is taken")
	}
	if !strings.Contains(err.Error(), "unable to bind capture server") {
		t.Errorf("error = %v, want it to mention the bind failure", err)
	}
}

func TestEnsureConsoleCookie(t *testing.T) {
	testConfig(t)
	t.Run("fresh cookie skips capture", func(t *testing.T) {
		plantConsoleCookie(t, "public_token=fresh", 0)
		defer os.Remove(ConfigPath())

		if err := EnsureConsoleCookie(); err != nil {
			t.Fatalf("EnsureConsoleCookie() error = %v, want nil", err)
		}

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.ConsoleCookie != "public_token=fresh" {
			t.Errorf("console_cookie = %q, want it left untouched", cfg.ConsoleCookie)
		}
	})

	t.Run("stale cookie attempts capture", func(t *testing.T) {
		// Failing the bind makes CaptureConsoleCookie error out, which proves
		// the stale cookie reached the capture step without opening a browser.
		failCaptureBind(t)
		plantConsoleCookie(t, "public_token=stale", 24*time.Hour)
		defer os.Remove(ConfigPath())

		err := EnsureConsoleCookie()
		if err == nil {
			t.Fatal("EnsureConsoleCookie() expected an error for a stale cookie")
		}
		if !strings.Contains(err.Error(), "unable to bind capture server") {
			t.Errorf("error = %v, want it to come from the capture attempt", err)
		}

		cfg, loadErr := Load()
		if loadErr != nil {
			t.Fatalf("Load() error = %v", loadErr)
		}
		if cfg.ConsoleCookie != "public_token=stale" {
			t.Errorf("console_cookie = %q, want the stale value to be left alone on failure", cfg.ConsoleCookie)
		}
	})

	t.Run("missing cookie attempts capture", func(t *testing.T) {
		failCaptureBind(t)
		os.Remove(ConfigPath())
		defer os.Remove(ConfigPath())

		err := EnsureConsoleCookie()
		if err == nil {
			t.Fatal("EnsureConsoleCookie() expected an error when no cookie is stored")
		}
		if !strings.Contains(err.Error(), "unable to bind capture server") {
			t.Errorf("error = %v, want it to come from the capture attempt", err)
		}
	})
}

// channelWait is how long a test waits for the handler to signal before
// deciding nothing was sent. The handler signals synchronously, so this only
// bounds the "assert nothing happened" cases.
const channelWait = 200 * time.Millisecond

func TestHasCookie(t *testing.T) {
	testConfig(t)
	tests := []struct {
		name   string
		header string
		cookie string
		want   bool
	}{
		{name: "present in the middle", header: "a=1; session=xyz; b=2", cookie: "session", want: true},
		{name: "present first", header: "session=xyz", cookie: "session", want: true},
		{name: "present last", header: "a=1; session=xyz", cookie: "session", want: true},
		{name: "absent", header: "a=1; b=2", cookie: "session", want: false},
		{name: "prefix is not a match", header: "session_id=xyz", cookie: "session", want: false},
		{name: "spaces around the equals are tolerated", header: "a=1; session = xyz ; b=2", cookie: "session", want: true},
		{name: "empty header", header: "", cookie: "session", want: false},
		{name: "valueless entry does not match", header: "session; a=1", cookie: "session", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasCookie(tt.header, tt.cookie); got != tt.want {
				t.Errorf("hasCookie(%q, %q) = %v, want %v", tt.header, tt.cookie, got, tt.want)
			}
		})
	}
}

// waitString returns the value sent on ch within channelWait, or ok=false.
func waitString(ch chan string) (string, bool) {
	select {
	case v := <-ch:
		return v, true
	case <-time.After(channelWait):
		return "", false
	}
}

// waitError returns the error sent on ch within channelWait, or ok=false.
func waitError(ch chan error) (error, bool) {
	select {
	case err := <-ch:
		return err, true
	case <-time.After(channelWait):
		return nil, false
	}
}

func mustJSON(t *testing.T, payload consoleCapturePayload) string {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return string(data)
}

func TestNewConsoleCaptureMux(t *testing.T) {
	testConfig(t)
	const (
		validCookie = "AWSALBTG=xyz; public_token=GOODTOKEN; session=SESSIONVALUE"
		validCSRF   = "GOODTOKEN"
	)

	tests := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
		wantCookie string
		wantErr    bool
	}{
		{
			name:       "valid payload accepted",
			method:     http.MethodPost,
			path:       "/capture",
			body:       mustJSON(t, consoleCapturePayload{Cookie: validCookie, CSRF: validCSRF}),
			wantStatus: http.StatusOK,
			wantCookie: validCookie,
		},
		{
			name:       "empty csrf is accepted",
			method:     http.MethodPost,
			path:       "/capture",
			body:       mustJSON(t, consoleCapturePayload{Cookie: validCookie}),
			wantStatus: http.StatusOK,
			wantCookie: validCookie,
		},
		{
			name:       "csrf mismatch rejected",
			method:     http.MethodPost,
			path:       "/capture",
			body:       mustJSON(t, consoleCapturePayload{Cookie: validCookie, CSRF: "SOMETHINGELSE"}),
			wantStatus: http.StatusBadRequest,
			wantErr:    true,
		},
		{
			name:       "missing cookie rejected",
			method:     http.MethodPost,
			path:       "/capture",
			body:       mustJSON(t, consoleCapturePayload{Cookie: "", CSRF: validCSRF}),
			wantStatus: http.StatusBadRequest,
			wantErr:    true,
		},
		{
			name:       "cookie without public_token rejected",
			method:     http.MethodPost,
			path:       "/capture",
			body:       mustJSON(t, consoleCapturePayload{Cookie: "AWSALBTG=xyz; session=SESSIONVALUE", CSRF: "whatever"}),
			wantStatus: http.StatusBadRequest,
			wantErr:    true,
		},
		{
			name:       "cookie without session rejected",
			method:     http.MethodPost,
			path:       "/capture",
			body:       mustJSON(t, consoleCapturePayload{Cookie: "AWSALBTG=xyz; public_token=GOODTOKEN", CSRF: validCSRF}),
			wantStatus: http.StatusBadRequest,
			wantErr:    true,
		},
		{
			name:       "invalid json rejected",
			method:     http.MethodPost,
			path:       "/capture",
			body:       "{not json",
			wantStatus: http.StatusBadRequest,
			wantErr:    true,
		},
		{
			name:       "GET is not allowed",
			method:     http.MethodGet,
			path:       "/capture",
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "favicon is not a capture",
			method:     http.MethodGet,
			path:       "/favicon.ico",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "unknown path is not a capture",
			method:     http.MethodGet,
			path:       "/anything",
			wantStatus: http.StatusNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cookieChan := make(chan string, 1)
			errorChan := make(chan error, 1)
			server := httptest.NewServer(newConsoleCaptureMux(cookieChan, errorChan))
			defer server.Close()

			var reader io.Reader
			if tt.body != "" {
				reader = strings.NewReader(tt.body)
			}
			req, err := http.NewRequest(tt.method, server.URL+tt.path, reader)
			if err != nil {
				t.Fatalf("http.NewRequest() error = %v", err)
			}
			req.Header.Set("Content-Type", "application/json")

			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("request %s %s: %v", tt.method, tt.path, err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}

			cookie, gotCookie := waitString(cookieChan)
			if tt.wantCookie != "" {
				if !gotCookie {
					t.Fatal("no cookie was delivered on cookieChan")
				}
				if cookie != tt.wantCookie {
					t.Errorf("cookie = %q, want %q", cookie, tt.wantCookie)
				}
			} else if gotCookie {
				t.Errorf("unexpected cookie delivered on cookieChan: %q", cookie)
			}

			captureErr, gotErr := waitError(errorChan)
			if tt.wantErr && !gotErr {
				t.Error("expected an error on errorChan, got none")
			}
			if !tt.wantErr && gotErr {
				t.Errorf("unexpected error on errorChan: %v", captureErr)
			}
		})
	}
}
