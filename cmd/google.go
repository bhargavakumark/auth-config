package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/bhargavakumark/auth-config/googleauth"
)

var (
	googleAccount   string
	googleGrant     string
	googleForce     bool
	googleCredsPath string
)

func newGoogleCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "google",
		Short: "Manage Google OAuth credentials",
	}
	cmd.AddCommand(newGoogleSetupCmd())
	cmd.AddCommand(newGoogleRefreshCmd())
	cmd.AddCommand(newGoogleShowCmd())
	return cmd
}

func newGoogleSetupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Set up a Google OAuth grant",
		RunE:  runGoogleSetup,
	}
	cmd.Flags().StringVar(&googleAccount, "account", "", "Google account email (defaults to the only account in config)")
	cmd.Flags().StringVar(&googleGrant, "grant", "", "Grant to set up: readonly, calendar, or gmail-write")
	cmd.Flags().BoolVar(&googleForce, "force", false, "Reconfigure even if the grant already exists")
	cmd.Flags().StringVar(&googleCredsPath, "credentials", "", "Path to Google OAuth client credentials JSON")
	return cmd
}

func newGoogleRefreshCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "refresh",
		Short: "Force a token refresh and save the new access token",
		RunE:  runGoogleRefresh,
	}
	cmd.Flags().StringVar(&googleAccount, "account", "", "Google account email (defaults to the only account in config)")
	cmd.Flags().StringVar(&googleGrant, "grant", "", "Grant to refresh: readonly, calendar, or gmail-write")
	return cmd
}

func newGoogleShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show stored Google accounts and tokens",
		RunE:  runGoogleShow,
	}
}

func resolveGoogleAccount(cfg *googleauth.Config, flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	if len(cfg.Accounts) == 1 {
		return cfg.Accounts[0].Account, nil
	}
	if len(cfg.Accounts) == 0 {
		return "", fmt.Errorf("no Google account in config; pass --account <email>")
	}
	return "", fmt.Errorf("multiple Google accounts in config; pass --account <email>")
}

func requireGrant() error {
	if googleGrant == "" {
		return fmt.Errorf("--grant is required (readonly, calendar, or gmail-write)")
	}
	return nil
}

func runGoogleSetup(cmd *cobra.Command, args []string) error {
	if err := requireGrant(); err != nil {
		return err
	}
	cfg, err := googleauth.LoadOrEmpty()
	if err != nil {
		return fmt.Errorf("loading google config: %w", err)
	}
	account, err := resolveGoogleAccount(cfg, googleAccount)
	if err != nil {
		return err
	}
	return googleauth.SetupGrant(googleauth.SetupOptions{
		Account:         account,
		Grant:           googleGrant,
		Force:           googleForce,
		CredentialsPath: googleCredsPath,
		In:              os.Stdin,
		Out:             os.Stdout,
	})
}

func runGoogleRefresh(cmd *cobra.Command, args []string) error {
	if err := requireGrant(); err != nil {
		return err
	}
	alias, err := googleauth.AliasForGrant(googleGrant)
	if err != nil {
		return err
	}
	cfg, err := googleauth.LoadOrEmpty()
	if err != nil {
		return fmt.Errorf("loading google config: %w", err)
	}
	account, err := resolveGoogleAccount(cfg, googleAccount)
	if err != nil {
		return err
	}
	tok, err := googleauth.ForceRefresh(context.Background(), account, alias)
	if err != nil {
		return err
	}
	if tok.Expiry.IsZero() {
		fmt.Printf("Refresh worked for %s (%s); no access expiry returned.\n", account, alias)
	} else {
		fmt.Printf("Refresh worked for %s (%s); new access expiry %s.\n", account, alias, tok.Expiry.Format("2006-01-02 15:04:05 MST"))
	}
	return nil
}
