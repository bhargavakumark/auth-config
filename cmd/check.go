package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/bhargavakumark/auth-config/googleauth"
	"github.com/bhargavakumark/auth-config/kite"
)

func newCheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Refresh credentials that are due and re-consent the ones Google rejected",
		RunE:  runCheck,
	}
}

func runCheck(cmd *cobra.Command, args []string) error {
	googleErr := googleauth.Check(context.Background(), googleauth.CheckOptions{
		In:  os.Stdin,
		Out: os.Stdout,
	})
	kiteErr := kite.Check(os.Stdout)
	if err := errors.Join(googleErr, kiteErr); err != nil {
		return err
	}
	fmt.Println("all credentials ok")
	return nil
}
