package kite

import (
	"fmt"
	"time"
)

// generateAccessToken is a variable so tests can avoid the browser flow.
var generateAccessToken = GenerateAccessToken

// generateAccessTokenNoInput is a variable so tests can avoid the browser flow.
var generateAccessTokenNoInput = GenerateAccessTokenNoInput

// AccessTokenFromToday reports whether the config has an access token
// timestamped on the current UTC day.
func (c *Config) AccessTokenFromToday() bool {
	if c == nil || c.AccessToken == "" || c.AccessTokenUpdated == nil {
		return false
	}
	updated := c.AccessTokenUpdated.In(time.UTC)
	now := time.Now().In(time.UTC)
	return updated.Year() == now.Year() && updated.YearDay() == now.YearDay()
}

// EnsureAccessToken returns the stored Kite access token when it was updated
// today (UTC). Otherwise it runs the Kite login flow with the stored API
// key/secret, saves the new token, and returns it. It never falls back to a
// stale token; every error is returned to the caller.
func EnsureAccessToken() (string, error) {
	return ensureAccessToken(generateAccessToken)
}

// EnsureAccessTokenNoInput is EnsureAccessToken with a login flow that never
// waits on stdin for a request token.
func EnsureAccessTokenNoInput() (string, error) {
	return ensureAccessToken(generateAccessTokenNoInput)
}

func ensureAccessToken(login func(apiKey, apiSecret string) (string, error)) (string, error) {
	cfg, err := Load()
	if err != nil {
		return "", err
	}
	if cfg.APIKey == "" || cfg.APISecret == "" {
		return "", fmt.Errorf("missing Kite API key or secret in %s; run 'auth-config kite setup'", ConfigPath())
	}
	if cfg.AccessTokenFromToday() {
		return cfg.AccessToken, nil
	}

	fmt.Println("Access token not found or invalid. Generating new access token...")
	accessToken, err := login(cfg.APIKey, cfg.APISecret)
	if err != nil {
		return "", fmt.Errorf("generating Kite access token: %w", err)
	}

	cfg.AccessToken = accessToken
	now := time.Now()
	cfg.AccessTokenUpdated = &now
	if err := Save(cfg); err != nil {
		return "", fmt.Errorf("saving Kite access token: %w", err)
	}
	fmt.Println("Access token saved successfully.")
	return accessToken, nil
}
