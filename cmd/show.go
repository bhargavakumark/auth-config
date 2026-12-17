package cmd

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/spf13/cobra"

	"github.com/bhargavakumark/auth-config/googleauth"
	"github.com/bhargavakumark/auth-config/kite"
)

func newShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show all stored credentials with secrets masked",
		RunE: func(cmd *cobra.Command, args []string) error {
			printGoogleShow()
			fmt.Println()
			printKiteShow()
			return nil
		},
	}
}

func runGoogleShow(cmd *cobra.Command, args []string) error {
	printGoogleShow()
	return nil
}

func printGoogleShow() {
	cfg, err := googleauth.Load()
	if err != nil {
		fmt.Println("Google: not configured")
		return
	}
	fmt.Println("Google:", googleauth.ConfigPath())
	for _, acct := range cfg.Accounts {
		fmt.Printf("  account:           %s\n", acct.Account)
		fmt.Printf("  client_id:         %s\n", acct.ClientCredentials.ClientID)
		for _, tok := range acct.Tokens {
			fmt.Printf("  token [%s]:        %s\n", tok.Alias, maskToken(tok.AccessToken))
			if tok.Alias == googleauth.TokenAliasGoogleCalendar {
				fmt.Printf("  expires at:        %s\n", tok.ExpiresAt.Format("2006-01-02 15:04:05 MST"))
				if tok.IsExpired() {
					fmt.Printf("  status:            EXPIRED (run 'auth-config google setup --grant %s --account %s --force')\n", googleauth.GrantForAlias(tok.Alias), acct.Account)
				}
				continue
			}
			if tok.Expiry.IsZero() {
				fmt.Println("  access expiry:     none")
			} else {
				fmt.Printf("  access expiry:     %s\n", tok.Expiry.Format("2006-01-02 15:04:05 MST"))
			}
			if tok.NeedsSetup() {
				fmt.Printf("  status:            needs setup (run 'auth-config google setup --grant %s --account %s')\n", googleauth.GrantForAlias(tok.Alias), acct.Account)
			} else if tok.RefreshToken == "" {
				fmt.Println("  status:            no refresh token")
			}
		}
	}
}

func runKiteShow(cmd *cobra.Command, args []string) error {
	printKiteShow()
	return nil
}

func printKiteShow() {
	kc, err := kite.Load()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			fmt.Println("Kite: not configured")
		} else {
			fmt.Printf("Kite: error reading config: %v\n", err)
		}
		return
	}
	fmt.Println("Kite Connect:", kite.ConfigPath())
	fmt.Printf("  api_key:           %s\n", kc.APIKey)
	fmt.Printf("  api_secret:        %s\n", maskToken(kc.APISecret))
	fmt.Printf("  access_token:      %s\n", maskToken(kc.AccessToken))
	if kc.AccessTokenUpdated != nil {
		fmt.Printf("  token updated:     %s\n", kc.AccessTokenUpdated.Format("2006-01-02 15:04:05 MST"))
	}
	if kc.ConsoleCookie != "" {
		fmt.Printf("  console_cookie:    %s\n", maskToken(kc.ConsoleCookie))
	} else {
		fmt.Println("  console_cookie:    not set")
	}
	if kc.ConsoleCookieUpdated != nil {
		fmt.Printf("  cookie updated:    %s\n", kc.ConsoleCookieUpdated.Format("2006-01-02 15:04:05 MST"))
	}
}
