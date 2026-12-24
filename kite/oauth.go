package kite

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"

	kiteconnect "github.com/zerodha/gokiteconnect/v4"
)

// GenerateAccessToken runs the Kite Connect login flow, starts a localhost
// callback server, opens the browser, and exchanges the request token for an
// access token. It falls back to manual request-token entry when the callback
// cannot be used.
func GenerateAccessToken(apiKey, apiSecret string) (string, error) {
	return generateAccessTokenFlow(apiKey, apiSecret, true)
}

// GenerateAccessTokenNoInput is GenerateAccessToken without the manual stdin
// fallback, for callers with no terminal to type a request token into.
func GenerateAccessTokenNoInput(apiKey, apiSecret string) (string, error) {
	return generateAccessTokenFlow(apiKey, apiSecret, false)
}

func generateAccessTokenFlow(apiKey, apiSecret string, allowManual bool) (string, error) {
	tempKc := kiteconnect.New(apiKey)
	redirectURL := "http://localhost:9901/callback"

	params := url.Values{}
	params.Set("redirect_uri", redirectURL)
	loginURL := tempKc.GetLoginURLWithparams(params)
	fmt.Printf("Login URL: %s\n", loginURL)

	tokenChan := make(chan string, 1)
	errorChan := make(chan error, 1)

	listener, err := net.Listen("tcp", "127.0.0.1:9901")
	if err != nil {
		return "", fmt.Errorf("unable to bind callback server on 127.0.0.1:9901 (is another process, e.g. an ssh tunnel, using the port?): %w", err)
	}

	mux := http.NewServeMux()
	successPage := `<html><head><title>Authorization Successful</title></head><body>
<h1>Authorization Successful!</h1><p>You can close this window and return to the application.</p>
</body></html>`

	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		status := r.URL.Query().Get("status")
		message := r.URL.Query().Get("message")
		requestToken := r.URL.Query().Get("request_token")
		if requestToken == "" {
			if len(r.URL.Query()) == 0 {
				errorChan <- fmt.Errorf("redirect_uri_not_configured: callback received with no parameters")
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, `<html><head><title>Redirect URI Not Configured</title></head><body>
<h1>Redirect URI Not Configured</h1>
<p>Set Redirect URL to <code>http://localhost:9901/callback</code> in the Kite Developer Dashboard.</p>
</body></html>`)
				return
			}
			errorChan <- fmt.Errorf("no request_token in callback (status %s: %s)", status, message)
			http.Error(w, "Authorization failed: no request_token received", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, successPage)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		tokenChan <- requestToken
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		requestToken := r.URL.Query().Get("request_token")
		if requestToken != "" {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, successPage)
			tokenChan <- requestToken
			return
		}
		if r.URL.Path == "/favicon.ico" {
			http.NotFound(w, r)
			return
		}
		http.NotFound(w, r)
	})

	server := &http.Server{
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	fmt.Println("Listening on http://localhost:9901 ...")
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			errorChan <- fmt.Errorf("server error: %w", err)
		}
		listener.Close()
	}()

	fmt.Println("Opening browser for authorization...")
	openBrowser(loginURL)

	var requestToken string
	select {
	case requestToken = <-tokenChan:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Shutdown(ctx)
	case err := <-errorChan:
		server.Shutdown(context.Background())
		if strings.Contains(err.Error(), "redirect_uri_not_configured") && allowManual {
			return generateAccessTokenManual(apiKey, apiSecret, loginURL)
		}
		return "", fmt.Errorf("authorization error: %w", err)
	case <-time.After(5 * time.Minute):
		server.Shutdown(context.Background())
		if !allowManual {
			return "", fmt.Errorf("authorization timeout: no callback received within 5 minutes")
		}
		return generateAccessTokenManual(apiKey, apiSecret, loginURL)
	}

	data, err := tempKc.GenerateSession(requestToken, apiSecret)
	if err != nil {
		return "", fmt.Errorf("error generating session: %w", err)
	}
	return data.AccessToken, nil
}

func generateAccessTokenManual(apiKey, apiSecret, loginURL string) (string, error) {
	fmt.Printf("Please visit the following URL to login:\n%s\n\n", loginURL)
	fmt.Print("Enter the request token from the redirect URL (or paste the full redirect URL): ")

	var requestToken string
	if _, err := fmt.Scanln(&requestToken); err != nil {
		return "", fmt.Errorf("error reading request token: %w", err)
	}
	requestToken = strings.TrimSpace(requestToken)
	if requestToken == "" {
		return "", errors.New("request token cannot be empty")
	}
	if strings.HasPrefix(requestToken, "http://") || strings.HasPrefix(requestToken, "https://") {
		tok, err := extractTokenFromURL(requestToken)
		if err != nil {
			return "", err
		}
		requestToken = tok
	}

	tempKc := kiteconnect.New(apiKey)
	data, err := tempKc.GenerateSession(requestToken, apiSecret)
	if err != nil {
		return "", fmt.Errorf("error generating session: %w", err)
	}
	return data.AccessToken, nil
}

func extractTokenFromURL(redirectURL string) (string, error) {
	parsedURL, err := url.Parse(redirectURL)
	if err != nil {
		return "", fmt.Errorf("error parsing redirect URL: %w", err)
	}
	token := parsedURL.Query().Get("request_token")
	if token == "" {
		return "", errors.New("request_token parameter not found in redirect URL")
	}
	return token, nil
}

func openBrowser(url string) {
	var err error
	switch runtime.GOOS {
	case "windows":
		err = exec.Command("cmd", "/c", "start", url).Start()
	case "darwin":
		err = exec.Command("open", "-a", "Firefox", url).Start()
		if err != nil {
			err = exec.Command("open", url).Start()
		}
	case "linux":
		err = exec.Command("firefox", url).Start()
		if err != nil {
			err = exec.Command("xdg-open", url).Start()
		}
	default:
		err = fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
	if err != nil {
		fmt.Printf("Could not automatically open browser: %v\n", err)
		fmt.Printf("Please manually open: %s\n", url)
	}
}
