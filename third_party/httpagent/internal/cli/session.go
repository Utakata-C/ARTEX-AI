package cli

import (
	"fmt"

	"httpagent/internal/config"
	"httpagent/internal/session"

	"github.com/spf13/cobra"
)

// NewSessionCmd creates the session management subcommand.
func NewSessionCmd(ctx *AppContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "session",
		Short: "Manage cookie sessions",
		Long:  "View or clear persistent cookie sessions.",
	}

	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all sessions",
		RunE: func(cmd *cobra.Command, args []string) error {
			return sessionList(ctx)
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "show [name]",
		Short: "Show session cookies",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return sessionShow(ctx, args[0])
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "clear [name]",
		Short: "Clear a session or all sessions",
		RunE: func(cmd *cobra.Command, args []string) error {
			name := ""
			if len(args) > 0 {
				name = args[0]
			}
			return sessionClear(ctx, name)
		},
	})

	return cmd
}

func ensureSessionManager(ctx *AppContext) (*session.Manager, error) {
	if ctx.SessionManager != nil {
		return ctx.SessionManager, nil
	}

	dir, err := config.DataDir()
	if err != nil {
		return nil, fmt.Errorf("cannot determine data directory: %w", err)
	}

	dir = dir + "/sessions"
	mgr, err := session.NewManager(dir)
	if err != nil {
		return nil, err
	}

	ctx.SessionManager = mgr
	ctx.SessionDir = dir
	return mgr, nil
}

func sessionList(ctx *AppContext) error {
	mgr, err := ensureSessionManager(ctx)
	if err != nil {
		return err
	}

	names, err := mgr.List()
	if err != nil {
		return fmt.Errorf("failed to list sessions: %w", err)
	}

	if len(names) == 0 {
		fmt.Println("No sessions found.")
		return nil
	}

	fmt.Println("Sessions:")
	for _, name := range names {
		fmt.Printf("  %s\n", name)
	}
	return nil
}

func sessionShow(ctx *AppContext, name string) error {
	mgr, err := ensureSessionManager(ctx)
	if err != nil {
		return err
	}

	cookies, err := mgr.Show(name)
	if err != nil {
		return fmt.Errorf("session %q not found", name)
	}

	fmt.Printf("Session: %s\n", name)
	fmt.Printf("Cookies: %d\n", len(cookies))
	for _, c := range cookies {
		fmt.Printf("  %s=%s (domain: %s, path: %s)\n", c.Name, c.Value, c.Domain, c.Path)
	}
	return nil
}

func sessionClear(ctx *AppContext, name string) error {
	mgr, err := ensureSessionManager(ctx)
	if err != nil {
		return err
	}

	if err := mgr.Clear(name); err != nil {
		return fmt.Errorf("failed to clear session: %w", err)
	}

	if name == "" {
		fmt.Println("All sessions cleared.")
	} else {
		fmt.Printf("Session %q cleared.\n", name)
	}
	return nil
}
