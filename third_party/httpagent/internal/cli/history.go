package cli

import (
	"fmt"
	"os"
	"strings"

	"httpagent/internal/config"
	"httpagent/internal/history"
	"httpagent/internal/output"
	"httpagent/pkg/model"

	"github.com/spf13/cobra"
)

// NewHistoryCmd creates the history management subcommand.
func NewHistoryCmd(ctx *AppContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "history",
		Short: "Manage request history",
		Long:  "View, replay, or clear HTTP request history.",
	}

	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List recent requests",
		RunE: func(cmd *cobra.Command, args []string) error {
			return historyList(ctx)
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "show [id]",
		Short: "Show request details",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return historyShow(ctx, args[0])
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "replay [id]",
		Short: "Replay a previous request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return historyReplay(ctx, args[0])
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "clear",
		Short: "Clear all history",
		RunE: func(cmd *cobra.Command, args []string) error {
			return historyClear(ctx)
		},
	})

	return cmd
}

func ensureHistoryManager(ctx *AppContext) (*history.Manager, error) {
	if ctx.HistoryManager != nil {
		return ctx.HistoryManager, nil
	}

	dir, err := config.DataDir()
	if err != nil {
		return nil, fmt.Errorf("cannot determine data directory: %w", err)
	}

	mgr, err := history.NewManager(dir)
	if err != nil {
		return nil, err
	}

	ctx.HistoryManager = mgr
	ctx.HistoryDir = dir
	return mgr, nil
}

func historyList(ctx *AppContext) error {
	mgr, err := ensureHistoryManager(ctx)
	if err != nil {
		return err
	}

	records, err := mgr.List(20)
	if err != nil {
		return err
	}

	if len(records) == 0 {
		fmt.Println(output.Colorize("No history records found.", output.Dim))
		return nil
	}

	fmt.Println(output.BoldText("\nRequest History (newest first):"))
	fmt.Println(output.Colorize(strings.Repeat("─", 80), output.Dim))

	for _, r := range records {
		methodColor := output.Green
		switch r.Method {
		case "POST":
			methodColor = output.Yellow
		case "PUT":
			methodColor = output.Blue
		case "DELETE":
			methodColor = output.Red
		case "PATCH":
			methodColor = output.Magenta
		}

		statusColor := output.StatusColor(r.ResponseStatus)
		fmt.Printf("  %s  %s  %s  %s  %dms\n",
			r.Timestamp.Format("15:04:05"),
			output.Colorize(fmt.Sprintf("%-7s", r.Method), methodColor),
			output.Colorize(truncateStr(r.URL, 45), output.Cyan),
			output.Colorize(fmt.Sprintf("%d", r.ResponseStatus), statusColor),
			r.DurationMs,
		)
	}

	fmt.Println()
	return nil
}

func historyShow(ctx *AppContext, id string) error {
	mgr, err := ensureHistoryManager(ctx)
	if err != nil {
		return err
	}

	record, err := mgr.Get(id)
	if err != nil {
		return fmt.Errorf("history record %q not found", id)
	}

	fmt.Println(output.BoldText("\nRequest Details:"))
	fmt.Println(output.Colorize(strings.Repeat("─", 60), output.Dim))
	fmt.Printf("  ID:        %s\n", record.ID)
	fmt.Printf("  Timestamp: %s\n", record.Timestamp.Format("2006-01-02 15:04:05"))
	fmt.Printf("  Method:    %s\n", record.Method)
	fmt.Printf("  URL:       %s\n", record.URL)
	fmt.Printf("  Status:    %s\n", output.StatusText(record.ResponseStatus, fmt.Sprintf("%d", record.ResponseStatus)))
	fmt.Printf("  Duration:  %dms\n", record.DurationMs)
	if record.Body != "" {
		body := record.Body
		if record.BodyTruncated {
			body += " (truncated)"
		}
		fmt.Printf("  Body:      %s\n", body)
	}
	fmt.Println()

	return nil
}

func historyReplay(ctx *AppContext, id string) error {
	mgr, err := ensureHistoryManager(ctx)
	if err != nil {
		return err
	}

	record, err := mgr.Get(id)
	if err != nil {
		return fmt.Errorf("history record %q not found", id)
	}

	fmt.Fprintf(os.Stderr, "%s %s %s\n",
		output.Colorize("Replaying:", output.Yellow),
		output.Colorize(record.Method, output.Bold),
		output.Colorize(record.URL, output.Cyan),
	)

	// Build options from the history record
	opts := model.DefaultOptions()
	opts.Method = record.Method
	opts.URL = record.URL
	if record.Body != "" && !record.BodyTruncated {
		opts.Data = record.Body
	}

	return ExecuteRequest(opts, ctx)
}

func historyClear(ctx *AppContext) error {
	mgr, err := ensureHistoryManager(ctx)
	if err != nil {
		return err
	}

	if err := mgr.Clear(); err != nil {
		return fmt.Errorf("failed to clear history: %w", err)
	}

	fmt.Println(output.Colorize("History cleared.", output.Green))
	return nil
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
