package cli

import (
	"sort"
	"strings"

	"httpagent/internal/config"
	"httpagent/pkg/model"

	"github.com/spf13/cobra"
)

const (
	// Flag names
	FlagMethod          = "method"
	FlagHeader          = "header"
	FlagData            = "data"
	FlagDataFile        = "data-file"
	FlagJSON            = "json"
	FlagJSONFile        = "json-file"
	FlagForm            = "form"
	FlagFormFile        = "form-file"
	FlagOutput          = "output"
	FlagOutputFile      = "output-file"
	FlagColor           = "color"
	FlagTimeout         = "timeout"
	FlagConnectTimeout  = "connect-timeout"
	FlagRedirect        = "redirect"
	FlagMaxRedirects    = "max-redirects"
	FlagProxy           = "proxy"
	FlagInsecure        = "insecure"
	FlagCACert          = "cacert"
	FlagCert            = "cert"
	FlagKey             = "key"
	FlagAuthBasic       = "auth-basic"
	FlagAuthBearer      = "auth-bearer"
	FlagAuthAPIKey      = "auth-apikey"
	FlagAuthDigest      = "auth-digest"
	FlagUserAgent       = "user-agent"
	FlagBrowser         = "browser"
	FlagSession         = "session"
	FlagSessionDir      = "session-dir"
	FlagVerbose         = "verbose"
	FlagSilent          = "silent"
	FlagStats           = "stats"
	FlagHTTP2           = "http2"
	FlagHTTP1           = "http1.1"
	FlagInclude         = "include"
	FlagNoBody          = "no-body"
	FlagMaxBodySize     = "max-body-size"
	FlagRaw             = "raw"
	FlagRawFile         = "raw-file"
	FlagRawScheme       = "raw-scheme"
	FlagNoAutoCookie    = "no-auto-cookie"
	FlagNoBrowser       = "no-browser"
	FlagNoUTLS          = "no-utls"
	FlagResolve         = "resolve"

	// Short flags
	FlagMethodShort = "X"
	FlagHeaderShort = "H"
	FlagDataShort   = "d"
	FlagJSONShort   = "j"
	FlagFormShort   = "F"
	FlagOutputShort = "o"
	FlagOutputFileShort = "O"
	FlagProxyShort  = "x"
	FlagInsecureShort = "k"
	FlagUserAgentShort = "A"
	FlagSessionShort = "s"
	FlagVerboseShort = "v"
	FlagIncludeShort = "i"
)

// RegisterRequestFlags adds all HTTP request flags to a cobra command.
func RegisterRequestFlags(cmd *cobra.Command) {
	cmd.Flags().StringP(FlagMethod, FlagMethodShort, "GET", "HTTP method")
	cmd.Flags().StringArrayP(FlagHeader, FlagHeaderShort, nil, "Custom header (Key: Value), repeatable")
	cmd.Flags().StringP(FlagData, FlagDataShort, "", "Raw request body")
	cmd.Flags().String(FlagDataFile, "", "Read request body from file")
	cmd.Flags().StringP(FlagJSON, FlagJSONShort, "", "JSON request body")
	cmd.Flags().String(FlagJSONFile, "", "Read JSON body from file")
	cmd.Flags().StringArrayP(FlagForm, FlagFormShort, nil, "Form field name=value, repeatable")
	cmd.Flags().StringArray(FlagFormFile, nil, "File upload field name@path, repeatable")
	cmd.Flags().StringP(FlagOutput, FlagOutputShort, "auto", "Output format: auto, raw, json, table")
	cmd.Flags().StringP(FlagOutputFile, FlagOutputFileShort, "", "Write response body to file (like curl -O/-o)")
	cmd.Flags().String(FlagColor, "auto", "Color mode: auto, always, never")
	cmd.Flags().Duration(FlagTimeout, 30*1000000000, "Request timeout") // 30s in ns
	cmd.Flags().Duration(FlagConnectTimeout, 10*1000000000, "TCP connect timeout")
	cmd.Flags().String(FlagRedirect, "follow", "Redirect policy: follow, none, limit")
	cmd.Flags().Int(FlagMaxRedirects, 10, "Max redirect count")
	cmd.Flags().StringP(FlagProxy, FlagProxyShort, "", "Proxy URL (http://host:port or socks5://host:port)")
	cmd.Flags().BoolP(FlagInsecure, FlagInsecureShort, false, "Skip TLS certificate verification")
	cmd.Flags().String(FlagCACert, "", "Custom CA certificate file")
	cmd.Flags().String(FlagCert, "", "Client certificate file")
	cmd.Flags().String(FlagKey, "", "Client certificate private key file")
	cmd.Flags().String(FlagAuthBasic, "", "Basic auth user:password")
	cmd.Flags().String(FlagAuthBearer, "", "Bearer token")
	cmd.Flags().StringArray(FlagAuthAPIKey, nil, "API key HeaderName:Value or query:Value, repeatable")
	cmd.Flags().String(FlagAuthDigest, "", "Digest auth user:password")
	cmd.Flags().StringP(FlagUserAgent, FlagUserAgentShort, "", "Custom User-Agent header")
	cmd.Flags().String(FlagBrowser, "", "Browser profile: chrome, firefox, safari, edge")
	cmd.Flags().StringP(FlagSession, FlagSessionShort, "", "Session name for cookie persistence")
	cmd.Flags().String(FlagSessionDir, "", "Session storage directory")
	cmd.Flags().BoolP(FlagVerbose, FlagVerboseShort, false, "Verbose output")
	cmd.Flags().Bool(FlagSilent, false, "Silent mode (only response body)")
	cmd.Flags().Bool(FlagStats, true, "Show timing statistics")
	cmd.Flags().Bool(FlagHTTP2, true, "Enable HTTP/2")
	cmd.Flags().Bool(FlagHTTP1, false, "Force HTTP/1.1 only (also disables uTLS; use --no-browser for minimal headers)")
	cmd.Flags().BoolP(FlagInclude, FlagIncludeShort, false, "Include response headers in output")
	cmd.Flags().Bool(FlagNoBody, false, "Only fetch headers, discard body")
	cmd.Flags().Int64(FlagMaxBodySize, 0, "Max response body size in bytes (0=unlimited)")
	cmd.Flags().StringP(FlagRaw, "r", "", "Raw HTTP request text (use '-' for stdin)")
	cmd.Flags().String(FlagRawFile, "", "Read raw HTTP request from file")
	cmd.Flags().String(FlagRawScheme, "", "Scheme for raw request URL (http or https; empty=auto-detect from port)")
	cmd.Flags().Bool(FlagNoAutoCookie, false, "Disable auto Set-Cookie retry")
	cmd.Flags().Bool(FlagNoBrowser, false, "Disable browser fingerprint, use minimal headers (like curl)")
	cmd.Flags().Bool(FlagNoUTLS, false, "Disable uTLS browser TLS fingerprint, use standard Go TLS")
	cmd.Flags().StringArray(FlagResolve, nil, "Override DNS: host:port:address (like curl --resolve), repeatable")
}

// BuildOptions extracts model.Options from cobra command flags.
func BuildOptions(cmd *cobra.Command) (model.Options, error) {
	opts := model.DefaultOptions()

	// URL is positional - handled by caller
	opts.URL, _ = cmd.Flags().GetString("url")

	opts.Method, _ = cmd.Flags().GetString(FlagMethod)
	opts.Headers, _ = cmd.Flags().GetStringArray(FlagHeader)
	opts.Data, _ = cmd.Flags().GetString(FlagData)
	opts.DataFile, _ = cmd.Flags().GetString(FlagDataFile)
	opts.JSONData, _ = cmd.Flags().GetString(FlagJSON)
	opts.JSONFile, _ = cmd.Flags().GetString(FlagJSONFile)
	opts.FormData, _ = cmd.Flags().GetStringArray(FlagForm)
	opts.FormFile, _ = cmd.Flags().GetStringArray(FlagFormFile)
	opts.Output, _ = cmd.Flags().GetString(FlagOutput)
	opts.OutputFile, _ = cmd.Flags().GetString(FlagOutputFile)
	opts.Color, _ = cmd.Flags().GetString(FlagColor)

	timeout, _ := cmd.Flags().GetDuration(FlagTimeout)
	opts.Timeout = timeout
	connTimeout, _ := cmd.Flags().GetDuration(FlagConnectTimeout)
	opts.ConnectTimeout = connTimeout

	opts.Redirect, _ = cmd.Flags().GetString(FlagRedirect)
	opts.MaxRedirects, _ = cmd.Flags().GetInt(FlagMaxRedirects)
	opts.Proxy, _ = cmd.Flags().GetString(FlagProxy)
	opts.Insecure, _ = cmd.Flags().GetBool(FlagInsecure)
	opts.CACert, _ = cmd.Flags().GetString(FlagCACert)
	opts.Cert, _ = cmd.Flags().GetString(FlagCert)
	opts.Key, _ = cmd.Flags().GetString(FlagKey)
	opts.AuthBasic, _ = cmd.Flags().GetString(FlagAuthBasic)
	opts.AuthBearer, _ = cmd.Flags().GetString(FlagAuthBearer)
	opts.AuthAPIKey, _ = cmd.Flags().GetStringArray(FlagAuthAPIKey)
	opts.AuthDigest, _ = cmd.Flags().GetString(FlagAuthDigest)
	opts.UserAgent, _ = cmd.Flags().GetString(FlagUserAgent)
	opts.Browser, _ = cmd.Flags().GetString(FlagBrowser)
	opts.Session, _ = cmd.Flags().GetString(FlagSession)
	opts.SessionDir, _ = cmd.Flags().GetString(FlagSessionDir)
	opts.Verbose, _ = cmd.Flags().GetBool(FlagVerbose)
	opts.Silent, _ = cmd.Flags().GetBool(FlagSilent)
	opts.ShowStats, _ = cmd.Flags().GetBool(FlagStats)
	opts.Include, _ = cmd.Flags().GetBool(FlagInclude)
	opts.NoBody, _ = cmd.Flags().GetBool(FlagNoBody)

	http1, _ := cmd.Flags().GetBool(FlagHTTP1)
	opts.ForceHTTP1 = http1

	http2, _ := cmd.Flags().GetBool(FlagHTTP2)
	opts.ForceHTTP2 = http2

	opts.MaxBodySize, _ = cmd.Flags().GetInt64(FlagMaxBodySize)
	opts.RawRequest, _ = cmd.Flags().GetString(FlagRaw)
	opts.RawFile, _ = cmd.Flags().GetString(FlagRawFile)
	opts.RawScheme, _ = cmd.Flags().GetString(FlagRawScheme)
	opts.NoAutoCookie, _ = cmd.Flags().GetBool(FlagNoAutoCookie)
	opts.NoBrowser, _ = cmd.Flags().GetBool(FlagNoBrowser)
	opts.NoUTLS, _ = cmd.Flags().GetBool(FlagNoUTLS)
	opts.Resolve, _ = cmd.Flags().GetStringArray(FlagResolve)

	// Normalize method
	opts.Method = strings.ToUpper(opts.Method)

	// Apply config-file defaults for anything the user did not set explicitly.
	applyConfigDefaults(cmd, &opts)

	return opts, nil
}

// applyConfigDefaults fills in values from the user's config file. Explicit
// command-line flags always win, and config headers never override a header the
// user passed with -H.
func applyConfigDefaults(cmd *cobra.Command, opts *model.Options) {
	cfg, err := config.Load()
	if err != nil || cfg == nil {
		return
	}

	if !cmd.Flags().Changed(FlagMethod) && cfg.DefaultMethod != "" && !cmdHasSubcommandMethod(cmd) {
		opts.Method = strings.ToUpper(cfg.DefaultMethod)
	}
	if !cmd.Flags().Changed(FlagOutput) && cfg.DefaultOutput != "" {
		opts.Output = cfg.DefaultOutput
	}
	if !cmd.Flags().Changed(FlagSession) && cfg.DefaultSession != "" {
		opts.Session = cfg.DefaultSession
	}
	if !cmd.Flags().Changed(FlagSessionDir) && cfg.SessionDir != "" {
		opts.SessionDir = cfg.SessionDir
	}

	if len(cfg.DefaultHeaders) == 0 {
		return
	}
	explicit := make(map[string]bool, len(opts.Headers))
	for _, h := range opts.Headers {
		if idx := strings.Index(h, ":"); idx > 0 {
			explicit[strings.ToLower(strings.TrimSpace(h[:idx]))] = true
		}
	}
	// Sorted iteration keeps header order stable between runs.
	names := make([]string, 0, len(cfg.DefaultHeaders))
	for name := range cfg.DefaultHeaders {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if explicit[strings.ToLower(name)] {
			continue
		}
		opts.Headers = append(opts.Headers, name+": "+cfg.DefaultHeaders[name])
	}
}

// cmdHasSubcommandMethod reports whether the command is a method shortcut such
// as "post", whose method must not be overridden by the config default.
func cmdHasSubcommandMethod(cmd *cobra.Command) bool {
	switch cmd.Name() {
	case "get", "post", "put", "delete", "patch", "head", "options", "trace":
		return true
	}
	return false
}
