package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/bhargavakumark/auth-config/googleauth"
)

func newCheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Refresh credentials that are due and re-consent the ones Google rejected",
		RunE:  runCheck,
	}
}

func runCheck(cmd *cobra.Command, args []string) error {
	if err := googleauth.Check(context.Background(), googleauth.CheckOptions{
		In:  os.Stdin,
		Out: os.Stdout,
	}); err != nil {
		return err
	}
	fmt.Println("all credentials ok")
	return nil
}
