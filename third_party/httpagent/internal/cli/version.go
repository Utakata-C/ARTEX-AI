package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

// NewVersionCmd creates the version subcommand.
func NewVersionCmd(version, commitHash, buildDate string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("httpagent %s\n", version)
			fmt.Printf("  commit: %s\n", commitHash)
			fmt.Printf("  built:  %s\n", buildDate)
		},
	}
}
