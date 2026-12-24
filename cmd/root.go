package cmd

import "github.com/spf13/cobra"

var rootCmd = &cobra.Command{
	Use:           "auth-config",
	Short:         "Manage API credentials for local tools",
	SilenceErrors: true,
	SilenceUsage:  true,
	CompletionOptions: cobra.CompletionOptions{
		DisableDescriptions: true,
	},
}

// Execute runs the root command.
func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.AddCommand(newCheckCmd())
	rootCmd.AddCommand(newGoogleCmd())
	rootCmd.AddCommand(newKiteCmd())
	rootCmd.AddCommand(newShowCmd())
}
