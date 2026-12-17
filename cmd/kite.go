package cmd

import (
	"os"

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

func runKiteSetup(cmd *cobra.Command, args []string) error {
	return kite.Setup(kite.SetupOptions{
		Force:            kiteForce,
		SetConsoleCookie: cmd.Flags().Changed("console-cookie"),
		ConsoleCookie:    kiteConsoleCookie,
		NoConsoleCapture: kiteNoConsoleCapture,
		APIKey:           kiteAPIKey,
		APISecret:        kiteAPISecret,
		In:               os.Stdin,
		Out:              os.Stdout,
	})
}
