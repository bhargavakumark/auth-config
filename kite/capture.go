package kite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/bhargavakumark/auth-config/loopback"
)

// consoleCaptureURL is the page the capture flow opens. The capturePort query
// parameter is what activates the Tampermonkey script; it does nothing without
// it, so an ordinary console.zerodha.com tab never captures anything.
const consoleCaptureURL = "https://console.zerodha.com/dashboard"

// consoleCapturePayload is the JSON body the Tampermonkey capture script POSTs
// to /capture. It mirrors scripts/zerodha-console-cookie-capture.user.js.
type consoleCapturePayload struct {
	Cookie     string `json:"cookie"`
	CSRF       string `json:"csrf"`
	Origin     string `json:"origin"`
	CapturedAt string `json:"capturedAt"`
}

// consoleCaptureListen binds the capture server. It is a variable so tests can
// force a bind failure; the port itself is chosen by loopback and then read back
// off the listener, because the browser URL has to name the port that was
// actually bound.
var consoleCaptureListen = func() (net.Listener, error) {
	return net.Listen("tcp", loopback.ListenAddr())
}

// CaptureConsoleCookie starts a one-shot HTTP server on the loopback capture
// port, opens the browser at console.zerodha.com tagged with that port, and
// waits for the Tampermonkey script to POST the console cookie set. It returns
// the assembled Cookie header exactly as the tradebook API needs it.
//
// A payload is accepted only when it carries a non-empty cookie that contains
// both the public_token and session cookies, and whose csrf field matches
// public_token. Anything else is rejected, and the returned error tells the
// caller to fall back to manual entry rather than falling back to a partial
// cookie on its own.
func CaptureConsoleCookie() (string, error) {
	cookieChan := make(chan string, 1)
	errorChan := make(chan error, 1)

	listener, err := consoleCaptureListen()
	if err != nil {
		return "", fmt.Errorf("unable to bind capture server (is another process, e.g. an ssh tunnel, using the port?): %w", err)
	}
	port, err := loopback.Port(listener)
	if err != nil {
		listener.Close()
		return "", fmt.Errorf("resolving capture port: %w", err)
	}

	mux := newConsoleCaptureMux(cookieChan, errorChan)

	server := &http.Server{
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			errorChan <- fmt.Errorf("capture server error: %w", err)
		}
	}()

	captureURL := fmt.Sprintf("%s?capturePort=%d", consoleCaptureURL, port)
	fmt.Printf("Listening on http://127.0.0.1:%d ...\n", port)
	fmt.Printf("Opening browser to capture the console cookie: %s\n", captureURL)
	openBrowser(captureURL)

	select {
	case cookie := <-cookieChan:
		fmt.Println("SUCCESS: received the console cookie from the browser")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			fmt.Printf("Error shutting down capture server: %v\n", err)
		}
		return cookie, nil
	case err := <-errorChan:
		server.Shutdown(context.Background())
		return "", fmt.Errorf("console cookie capture failed: %w", err)
	case <-time.After(3 * time.Minute):
		server.Shutdown(context.Background())
		return "", fmt.Errorf("timed out after 3 minutes waiting for the console cookie. Fall back to manual entry: auth-config kite setup --console-cookie <value>")
	}
}

// newConsoleCaptureMux builds the handler set for the console capture server.
// A validated cookie is delivered on cookieChan; any rejection is delivered on
// errorChan so CaptureConsoleCookie can abort instead of waiting out its
// timeout. It is split out of CaptureConsoleCookie so the HTTP contract can be
// tested without binding the fixed port or opening a browser.
func newConsoleCaptureMux(cookieChan chan<- string, errorChan chan<- error) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/capture", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var payload consoleCapturePayload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			errorChan <- fmt.Errorf("decoding capture payload: %w", err)
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}

		if payload.Cookie == "" {
			errorChan <- errors.New("capture payload carried no cookie")
			http.Error(w, "cookie is required", http.StatusBadRequest)
			return
		}

		// The tradebook API needs the public_token cookie for its csrf query
		// parameter. Without it the captured header would look complete but
		// fail on the first request, so reject it here.
		csrf := ExtractCSRFToken(payload.Cookie)
		if csrf == "" {
			errorChan <- errors.New("captured cookie has no public_token")
			http.Error(w, "cookie must contain public_token", http.StatusBadRequest)
			return
		}
		if payload.CSRF != "" && payload.CSRF != csrf {
			errorChan <- fmt.Errorf("captured csrf %q does not match public_token in the cookie", payload.CSRF)
			http.Error(w, "csrf does not match cookie", http.StatusBadRequest)
			return
		}

		// session is HttpOnly and carries the authenticated session. Its absence
		// means the browser-side capture could not read HttpOnly cookies, so the
		// header would be missing them and fail on the first request.
		if !hasCookie(payload.Cookie, "session") {
			errorChan <- errors.New("captured cookie has no session cookie; HttpOnly cookies are probably invisible (set Tampermonkey cookie access to All, or install Tampermonkey Beta)")
			http.Error(w, "cookie must contain session", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"ok":true}`)

		cookieChan <- payload.Cookie
	})

	// Everything else, including /favicon.ico, is a 404 so a stray browser
	// request is never mistaken for a capture.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	return mux
}

// hasCookie reports whether a Cookie header string carries a cookie with the
// exact given name. The name must match up to the '=' so a cookie named
// "session_id" does not satisfy a lookup for "session".
func hasCookie(header, name string) bool {
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		idx := strings.Index(part, "=")
		if idx == -1 {
			continue
		}
		if strings.TrimSpace(part[:idx]) == name {
			return true
		}
	}
	return false
}

// ExtractCSRFToken returns the public_token value from a Cookie header.
func ExtractCSRFToken(cookie string) string {
	for _, part := range strings.Split(cookie, ";") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, "public_token") {
			continue
		}
		idx := strings.Index(part, "=")
		if idx == -1 {
			continue
		}
		if token := strings.TrimSpace(part[idx+1:]); token != "" {
			return token
		}
	}
	return ""
}
