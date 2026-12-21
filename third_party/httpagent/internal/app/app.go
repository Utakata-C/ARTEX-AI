package app

import (
	"os"

	"httpagent/internal/cli"
	"httpagent/internal/output"
)

// Run is the main application entry point.
func Run(version, commitHash, buildDate string) error {
	// Initialize color detection
	output.SetMode(output.DetectColorMode("auto"))

	// Build app context
	appCtx := cli.NewAppContext(version, commitHash, buildDate)

	// Build the root command
	rootCmd := cli.NewRootCmd(appCtx)

	// Add method shortcut subcommands
	cli.AddMethodSubcommands(rootCmd, appCtx)

	// Add management subcommands
	rootCmd.AddCommand(cli.NewVersionCmd(version, commitHash, buildDate))
	rootCmd.AddCommand(cli.NewHistoryCmd(appCtx))
	rootCmd.AddCommand(cli.NewSessionCmd(appCtx))
	rootCmd.AddCommand(cli.NewDirbCmd(appCtx))

	// Execute
	return rootCmd.Execute()
}

// ExitWithCode exits the process with the given exit code.
// Used by the CLI layer.
func ExitWithCode(code int) {
	os.Exit(code)
}
