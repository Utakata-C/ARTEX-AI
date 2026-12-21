package cli

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"httpagent/internal/auth"
	"httpagent/internal/client"
	"httpagent/internal/fuzzer"
	"httpagent/internal/output"
	"httpagent/pkg/model"

	"github.com/spf13/cobra"
)

const (
	FlagWordlist     = "wordlist"
	FlagConcurrency  = "concurrency"
	FlagExtensions   = "extensions"
	FlagStatusFilter = "status-filter"
	FlagHide404      = "hide-404"
	FlagHide403      = "hide-403"
)

// NewDirbCmd creates the directory brute-force subcommand.
func NewDirbCmd(ctx *AppContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dirb <URL>",
		Short: "Directory brute-force scanning",
		Long: `Concurrent directory brute-force scanning with wordlist support.
Uses the same HTTP client infrastructure (browser fingerprint, uTLS, proxy, auth).

EXAMPLES:
  httpagent dirb https://example.com -w common.txt
  httpagent dirb https://example.com -w common.txt -e php,asp,jsp -c 50
  httpagent dirb https://example.com -w dirs.txt --proxy http://127.0.0.1:10808
  httpagent dirb https://example.com -w dirs.txt --auth-bearer token123`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDirb(cmd, args[0], ctx)
		},
	}

	// Dirb-specific flags
	cmd.Flags().StringP(FlagWordlist, "w", "", "Path to wordlist file (required)")
	cmd.Flags().IntP(FlagConcurrency, "c", 30, "Number of concurrent workers")
	cmd.Flags().StringP(FlagExtensions, "e", "", "File extensions, comma-separated (e.g., php,asp,jsp)")
	cmd.Flags().StringP(FlagStatusFilter, "f", "", "Only show these status codes, comma-separated (e.g., 200,302,403)")
	cmd.Flags().Bool(FlagHide404, true, "Hide 404 Not Found responses")
	cmd.Flags().Bool(FlagHide403, false, "Hide 403 Forbidden responses")

	// Also register standard HTTP flags (proxy, auth, browser, etc.)
	RegisterRequestFlags(cmd)
	// Hide output format flag — not applicable in dirb mode
	cmd.Flags().MarkHidden("output")

	return cmd
}

func runDirb(cmd *cobra.Command, url string, ctx *AppContext) error {
	// Wordlist is required
	wordlistPath, _ := cmd.Flags().GetString(FlagWordlist)
	if wordlistPath == "" {
		return fmt.Errorf("--wordlist/-w is required")
	}

	// Open wordlist
	f, err := os.Open(wordlistPath)
	if err != nil {
		return fmt.Errorf("failed to open wordlist %q: %w", wordlistPath, err)
	}
	defer f.Close()

	// Build HTTP options from standard flags
	opts, err := BuildOptions(cmd)
	if err != nil {
		return fmt.Errorf("failed to build options: %w", err)
	}
	opts.URL = url
	opts.Method = "GET"
	// Force HTTP/1.1 for dirb: connection pooling with multiple TCP connections
	// handles high concurrency better than HTTP/2 multiplexing over a single pipe
	opts.ForceHTTP1 = true

	// Validate
	if err := opts.Validate(); err != nil {
		return err
	}

	// Build HTTP client (with uTLS + browser fingerprint if not disabled)
	httpTransport, err := client.NewTransport(opts)
	if err != nil {
		return fmt.Errorf("failed to create transport: %w", err)
	}

	httpClient := &http.Client{
		Transport:     httpTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}

	// Parse dirb-specific options
	concurrency, _ := cmd.Flags().GetInt(FlagConcurrency)
	extStr, _ := cmd.Flags().GetString(FlagExtensions)
	filterStr, _ := cmd.Flags().GetString(FlagStatusFilter)
	hide404, _ := cmd.Flags().GetBool(FlagHide404)
	hide403, _ := cmd.Flags().GetBool(FlagHide403)

	var extensions []string
	if extStr != "" {
		for _, e := range strings.Split(extStr, ",") {
			e = strings.TrimSpace(e)
			if e != "" {
				extensions = append(extensions, e)
			}
		}
	}

	var statusFilter []int
	if filterStr != "" {
		for _, s := range strings.Split(filterStr, ",") {
			s = strings.TrimSpace(s)
			if code, err := strconv.Atoi(s); err == nil {
				statusFilter = append(statusFilter, code)
			}
		}
	}

	// Build auth provider so authenticated scans work like single requests.
	authProvider, err := auth.NewAuthProvider(opts)
	if err != nil {
		return err
	}
	var authFn func(req *http.Request) error
	if authProvider.Name() != "none" {
		authFn = authProvider.Apply
	}

	// Create scanner
	scanner := fuzzer.New(fuzzer.Options{
		Client:       httpClient,
		BaseURL:      url,
		Concurrency:  concurrency,
		Extensions:   extensions,
		StatusFilter: statusFilter,
		Hide404:      hide404,
		Hide403:      hide403,
		Headers:      opts.Headers,
		Auth:         authFn,
	})

	// Run scan
	stats, err := scanner.Run(f)
	if err != nil {
		return err
	}
	_ = stats

	return nil
}

// ensure imports
var _ = output.StatusText
var _ = model.Options{}
var _ = client.NewTransport
