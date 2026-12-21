package cli

import (
	"fmt"
	"net"
	"os"
	"strings"

	"httpagent/internal/rawparser"

	"github.com/spf13/cobra"
)

// NewRootCmd creates the root cobra command for httpagent.
func NewRootCmd(ctx *AppContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "httpagent [method] <URL>",
		Short: "HTTP Agent - A modern curl replacement",
		Long: `HTTP Agent is a feature-rich HTTP request tool designed to replace curl.
It supports HTTP/1.1 and HTTP/2, multiple auth methods, session management,
JSON highlighting, timing statistics, and more.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.ArbitraryArgs,
		RunE:          makeRunRequest(ctx),
	}

	// Register all flags
	RegisterRequestFlags(cmd)

	return cmd
}

// AddMethodSubcommands adds the method shortcut subcommands (get, post, etc.)
func AddMethodSubcommands(root *cobra.Command, ctx *AppContext) {
	methods := []string{"get", "post", "put", "delete", "patch", "head", "options", "trace"}
	for _, m := range methods {
		method := m
		cmd := &cobra.Command{
			Use:   fmt.Sprintf("%s <URL>", method),
			Short: fmt.Sprintf("Send a %s request", method),
			Long:  fmt.Sprintf("Shortcut for httpagent --method %s <URL>", method),
			Args:  cobra.MinimumNArgs(1),
			RunE:  makeRunRequest(ctx),
		}
		RegisterRequestFlags(cmd)
		// Override the default for the already-registered --method flag
		cmd.Flags().Lookup(FlagMethod).DefValue = method
		_ = cmd.Flags().Set(FlagMethod, method)
		root.AddCommand(cmd)
	}
}

// makeRunRequest creates a RunE function that has access to the app context.
func makeRunRequest(ctx *AppContext) func(cmd *cobra.Command, args []string) error {
	return func(cmd *cobra.Command, args []string) error {
		// Build options (must happen first for raw mode detection)
		opts, err := BuildOptions(cmd)
		if err != nil {
			return fmt.Errorf("failed to build options: %w", err)
		}

		// In raw mode, we don't need positional args
		isRaw := opts.RawFile != "" || opts.RawRequest != ""

		if !isRaw {
			// Determine URL and method from positional args
			var urlStr string
			var method string

			if len(args) >= 2 {
				firstArg := strings.ToUpper(args[0])
				validMethods := map[string]bool{
					"GET": true, "POST": true, "PUT": true, "DELETE": true,
					"PATCH": true, "HEAD": true, "OPTIONS": true, "TRACE": true,
				}
				if validMethods[firstArg] {
					method = firstArg
					urlStr = args[1]
				} else {
					urlStr = args[0]
				}
			} else if len(args) == 1 {
				urlStr = args[0]
			} else {
				return fmt.Errorf("URL is required (or use --raw/--raw-file for raw request mode)")
			}

			// If method not determined from positional args, check the flag
			if method == "" {
				m, _ := cmd.Flags().GetString(FlagMethod)
				if m != "" {
					method = strings.ToUpper(m)
				}
			}
			if method == "" {
				method = "GET"
			}

			opts.Method = method
			opts.URL = urlStr

			// Validate
			if err := opts.Validate(); err != nil {
				return err
			}
		} else {
			// Raw mode: validate raw options
			if err := opts.Validate(); err != nil {
				return err
			}

			// Handle raw HTTP request mode
			var rawText string
			if opts.RawFile != "" {
				data, err := os.ReadFile(opts.RawFile)
				if err != nil {
					return fmt.Errorf("failed to read raw request file %q: %w", opts.RawFile, err)
				}
				rawText = string(data)
			} else if opts.RawRequest == "-" {
				// Read from stdin
				var stdinBuilder strings.Builder
				buf := make([]byte, 4096)
				for {
					n, err := os.Stdin.Read(buf)
					if n > 0 {
						stdinBuilder.Write(buf[:n])
					}
					if err != nil || n == 0 {
						break
					}
				}
				rawText = stdinBuilder.String()
			} else {
				rawText = opts.RawRequest
			}

			if rawText == "" {
				return fmt.Errorf("empty raw request")
			}

			// Parse the raw HTTP request
			parsed, err := rawparser.ParseString(rawText)
			if err != nil {
				return fmt.Errorf("failed to parse raw HTTP request: %w", err)
			}

			// Build URL from Host header + path.
			// Default scheme is https, but auto-detect common HTTP ports so
			// raw requests to plain-HTTP internal services don't fail with a
			// confusing TLS error. User can still override with --raw-scheme.
			scheme := opts.RawScheme
			if scheme == "" {
				scheme = autoDetectScheme(parsed)
			}
			builtURL, err := parsed.BuildURL(scheme)
			if err != nil {
				return fmt.Errorf("failed to build URL from raw request: %w", err)
			}

			// Override options with parsed data
			opts.Method = parsed.Method
			opts.URL = builtURL
			opts.Headers = parsed.HeaderLines()

			// Set body if present. The raw bytes carry their own Content-Type, so
			// they go through the raw body provider regardless of the media type;
			// that keeps binary payloads and exact byte lengths intact instead of
			// re-encoding them as JSON or forms.
			if len(parsed.Body) > 0 {
				opts.RawBody = parsed.Body
			}

			// Re-validate now that URL is set
			if err := opts.Validate(); err != nil {
				return err
			}
		}

		// Execute the request
		return ExecuteRequest(opts, ctx)
	}
}

// autoDetectScheme guesses the URL scheme from the raw request's Host port.
//   - port 80 / common non-TLS ports → http
//   - port 443 or no port → https (modern default)
//   - other ports → https by default (user can override with --raw-scheme)
func autoDetectScheme(parsed *rawparser.ParsedRequest) string {
	host, ok := parsed.Header("Host")
	if !ok || host == "" {
		return "https"
	}

	_, port, err := net.SplitHostPort(host)
	if err != nil {
		// No explicit port in Host
		return "https"
	}

	switch port {
	case "80", "8080", "8000", "8888", "3000", "5000", "7001", "8081", "9090":
		return "http"
	case "443":
		return "https"
	default:
		// Ambiguous port — prefer http for common internal app ports,
		// otherwise fall back to https
		return "https"
	}
}
