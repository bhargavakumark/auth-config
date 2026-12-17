package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/bhargavakumark/auth-config/kite"
)

var (
	kiteForce            bool
	kiteConsoleCookie    string
	kiteNoConsoleCapture bool
	kiteAPIKey           string
	kiteAPISecret        string
)

func newKiteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "kite",
		Short: "Manage Kite Connect credentials",
	}
	cmd.AddCommand(newKiteSetupCmd())
	cmd.AddCommand(newKiteShowCmd())
	return cmd
}

func newKiteSetupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Set up Kite Connect credentials and console cookie",
		RunE:  runKiteSetup,
	}
	cmd.Flags().BoolVar(&kiteForce, "force", false, "Reconfigure even if credentials already exist")
	cmd.Flags().StringVar(&kiteConsoleCookie, "console-cookie", "", "Set the Zerodha console cookie (pass '-' to read from stdin)")
	cmd.Flags().BoolVar(&kiteNoConsoleCapture, "no-console-cookie-capture", false, "Skip browser capture and paste the console cookie by hand")
	cmd.Flags().StringVar(&kiteAPIKey, "api-key", "", "Kite Connect API key")
	cmd.Flags().StringVar(&kiteAPISecret, "api-secret", "", "Kite Connect API secret")
	return cmd
}

func newKiteShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show stored Kite Connect credentials",
		RunE:  runKiteShow,
	}
}

func loadKiteOrEmpty() (*kite.Config, error) {
	cfg, err := kite.Load()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return &kite.Config{}, nil
		}
		return nil, err
	}
	return cfg, nil
}

func runKiteSetup(cmd *cobra.Command, args []string) error {
	reader := bufio.NewReader(os.Stdin)
	if cmd.Flags().Changed("console-cookie") && kiteNoConsoleCapture {
		return fmt.Errorf("--console-cookie and --no-console-cookie-capture cannot be used together")
	}

	if cmd.Flags().Changed("console-cookie") {
		val := kiteConsoleCookie
		if val == "-" {
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				return fmt.Errorf("reading console cookie from stdin: %w", err)
			}
			val = strings.TrimSpace(string(data))
		}
		if err := kite.SaveConsoleCookie(val); err != nil {
			return fmt.Errorf("saving console cookie: %w", err)
		}
		if val == "" {
			fmt.Println("Console cookie cleared.")
		} else {
			fmt.Println("Console cookie saved.")
		}
		return nil
	}

	cfg, err := loadKiteOrEmpty()
	if err != nil {
		return fmt.Errorf("loading kite config: %w", err)
	}
	hasCredentials := cfg.APIKey != "" && cfg.APISecret != ""

	if hasCredentials && !kiteForce {
		if cfg.AccessToken != "" && cfg.AccessTokenUpdated != nil {
			tokenUTC := cfg.AccessTokenUpdated.In(time.UTC)
			today := time.Now().In(time.UTC)
			if tokenUTC.Year() == today.Year() && tokenUTC.YearDay() == today.YearDay() {
				fmt.Println("Kite Connect already configured with a valid token (from today). Use --force to reconfigure.")
			} else {
				fmt.Println("Access token has expired (not from today). Refreshing with existing API key/secret...")
			}
		} else {
			fmt.Println("No access token found. Generating new one with existing credentials...")
		}
	}

	needsToken := !hasCredentials || kiteForce || cfg.AccessToken == "" || cfg.AccessTokenUpdated == nil ||
		cfg.AccessTokenUpdated.In(time.UTC).Year() != time.Now().In(time.UTC).Year() ||
		cfg.AccessTokenUpdated.In(time.UTC).YearDay() != time.Now().In(time.UTC).YearDay()
	if needsToken {
		if !hasCredentials || kiteForce {
			fmt.Println("--- Kite Connect ---")
			if kiteAPIKey != "" {
				cfg.APIKey = kiteAPIKey
			} else if cfg.APIKey != "" {
				fmt.Printf("API key [%s, press ENTER to keep]: ", cfg.APIKey)
				if v := strings.TrimSpace(readLine(reader)); v != "" {
					cfg.APIKey = v
				}
			} else {
				fmt.Print("API key: ")
				if v := strings.TrimSpace(readLine(reader)); v != "" {
					cfg.APIKey = v
				}
			}
			if kiteAPISecret != "" {
				cfg.APISecret = kiteAPISecret
			} else if cfg.APISecret != "" {
				fmt.Printf("API secret [%s, press ENTER to keep]: ", maskToken(cfg.APISecret))
				if v := strings.TrimSpace(readLine(reader)); v != "" {
					cfg.APISecret = v
				}
			} else {
				fmt.Print("API secret: ")
				if v := strings.TrimSpace(readLine(reader)); v != "" {
					cfg.APISecret = v
				}
			}
		}
		if cfg.APIKey == "" || cfg.APISecret == "" {
			return fmt.Errorf("API key and secret are required")
		}
		fmt.Println("\nStarting Kite Connect OAuth flow...")
		accessToken, err := kite.GenerateAccessToken(cfg.APIKey, cfg.APISecret)
		if err != nil {
			return fmt.Errorf("oauth failed: %w", err)
		}
		cfg.AccessToken = accessToken
		now := time.Now()
		cfg.AccessTokenUpdated = &now
		if err := kite.Save(cfg); err != nil {
			return fmt.Errorf("saving kite config: %w", err)
		}
		fmt.Println("Kite Connect credentials saved.")
	}

	if kiteNoConsoleCapture {
		if kite.LoadConsoleCookie() == "" {
			fmt.Println("\n--- Console Cookie (optional, for tradebook access) ---")
			fmt.Println("Paste the cookie from the Zerodha console website (press ENTER twice to skip):")
			if v := readMultiline(reader); v != "" {
				if err := kite.SaveConsoleCookie(v); err != nil {
					return fmt.Errorf("saving console cookie: %w", err)
				}
				fmt.Println("Console cookie saved.")
			}
		}
	} else if err := kite.EnsureConsoleCookie(); err != nil {
		return fmt.Errorf("console cookie: %w", err)
	}
	return nil
}
