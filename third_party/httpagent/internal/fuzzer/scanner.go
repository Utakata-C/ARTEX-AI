package fuzzer

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"httpagent/internal/output"
)

// Result holds the outcome of a single directory probe.
type Result struct {
	Path        string
	StatusCode  int
	ContentLen  int64
	RedirectURL string
	Duration    time.Duration
	Error       error
}

// Stats holds aggregate scan statistics.
//
// Total and Errors use atomic.Int64 rather than a plain int64 because Go requires
// 64-bit atomics to be 8-byte aligned; on 386 a plain int64 field after a map
// (4-byte pointer) lands at offset 12 and atomic.AddInt64 panics with
// "unaligned 64-bit atomic operation". The atomic.Int64 type carries the align64
// marker so the compiler aligns it correctly on every architecture.
type Stats struct {
	Total   atomic.Int64
	ByCode  map[int]int64
	Errors  atomic.Int64
	Elapsed time.Duration
}

// Scanner performs concurrent directory brute-forcing.
type Scanner struct {
	client        *http.Client
	baseURL       string
	concurrency   int
	extensions    []string
	statusFilter  map[int]bool
	hide404       bool
	hide403       bool
	quiet         bool

	// headers and auth are applied to every probe so scanning an authenticated
	// area works the same way as a single request does.
	headers []string
	auth    func(req *http.Request) error

	// Internal
	paths   chan string
	results chan Result
	done    chan struct{}
	writer  io.Writer
}

// Options configures the scanner.
type Options struct {
	Client       *http.Client
	BaseURL      string
	Concurrency  int
	Extensions   []string
	StatusFilter []int // if empty, show all
	Hide404      bool
	Hide403      bool
	Quiet        bool // suppress real-time output, just show summary

	// Headers are "Key: Value" strings applied to every probe; repeated names
	// keep every value. Auth is called to add credentials to each probe.
	Headers []string
	Auth    func(req *http.Request) error
}

// New creates a new Scanner.
func New(opts Options) *Scanner {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 30
	}
	if opts.Concurrency > 200 {
		opts.Concurrency = 200
	}

	statusFilter := make(map[int]bool)
	for _, code := range opts.StatusFilter {
		statusFilter[code] = true
	}

	return &Scanner{
		client:       opts.Client,
		baseURL:      strings.TrimRight(opts.BaseURL, "/"),
		concurrency:  opts.Concurrency,
		extensions:   opts.Extensions,
		statusFilter: statusFilter,
		hide404:      opts.Hide404,
		hide403:      opts.Hide403,
		quiet:        opts.Quiet,
		headers:      opts.Headers,
		auth:         opts.Auth,
		paths:        make(chan string, opts.Concurrency*10),
		results:      make(chan Result, opts.Concurrency*2),
		done:         make(chan struct{}),
		writer:       os.Stdout,
	}
}

// Run executes the scan with the given wordlist reader.
func (s *Scanner) Run(wordlist io.Reader) (*Stats, error) {
	startTime := time.Now()
	stats := &Stats{ByCode: make(map[int]int64)}

	// Print header
	if !s.quiet {
		fmt.Fprintf(s.writer, "\n%s\n", output.BoldText("Dirb Scan"))
		fmt.Fprintf(s.writer, "  Target:  %s\n", output.Colorize(s.baseURL, output.Cyan))
		if len(s.extensions) > 0 {
			fmt.Fprintf(s.writer, "  Exts:    %s\n", output.Colorize(strings.Join(s.extensions, ","), output.Yellow))
		}
		fmt.Fprintf(s.writer, "  Workers: %d\n\n", s.concurrency)
		fmt.Fprintf(s.writer, "%s  %s    %s      %s\n",
			output.Colorize("Status", output.Bold),
			output.Colorize("Size", output.Bold),
			output.Colorize("Time", output.Bold),
			output.Colorize("Path", output.Bold),
		)
		fmt.Fprintf(s.writer, "%s\n", output.DimText(strings.Repeat("─", 70)))
	}

	// Start worker pool
	var wg sync.WaitGroup
	for i := 0; i < s.concurrency; i++ {
		wg.Add(1)
		go s.worker(&wg)
	}

	// Start collector
	var collectorWg sync.WaitGroup
	collectorWg.Add(1)
	go s.collector(&collectorWg, stats)

	// Feed paths
	s.feedPaths(wordlist)
	close(s.paths)

	// Wait for all workers
	wg.Wait()
	close(s.results)

	// Wait for collector
	collectorWg.Wait()

	stats.Elapsed = time.Since(startTime)

	// Print summary
	s.printSummary(stats)

	return stats, nil
}

func (s *Scanner) worker(wg *sync.WaitGroup) {
	defer wg.Done()
	for path := range s.paths {
		s.probe(path)
	}
}

func (s *Scanner) probe(path string) {
	url := s.baseURL + path
	start := time.Now()

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		s.results <- Result{Path: path, Error: err}
		return
	}

	// Apply the same headers and authentication a single request would use, so
	// scanning behind a login or an API key behaves consistently.
	req.Header.Set("User-Agent", "httpagent/1.0.0")
	req.Header.Set("Accept", "*/*")
	for _, h := range s.headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if name == "" || strings.EqualFold(name, "Accept-Encoding") {
			continue
		}
		if strings.EqualFold(name, "Host") {
			req.Host = value
			continue
		}
		req.Header.Add(name, value)
	}
	if s.auth != nil {
		if err := s.auth(req); err != nil {
			s.results <- Result{Path: path, Error: err, Duration: time.Since(start)}
			return
		}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		s.results <- Result{Path: path, Error: err, Duration: time.Since(start)}
		return
	}
	defer resp.Body.Close()

	// Read the body so the connection can be pooled, but cap it to avoid pulling
	// down large files during a scan.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	cl := resp.ContentLength
	if cl < 0 {
		cl = int64(len(body))
	}

	result := Result{
		Path:       path,
		StatusCode: resp.StatusCode,
		ContentLen: cl,
		Duration:   time.Since(start),
	}

	// Capture redirect location
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc, err := resp.Location(); err == nil {
			result.RedirectURL = loc.String()
		}
	}

	s.results <- result
}

// maxProbeBody bounds how much of a probe response is read. The exact body size
// is what a scan reports, so 1 MiB is enough for directory listings while
// keeping large downloads out of memory.
const maxProbeBody = 1 << 20

func (s *Scanner) collector(wg *sync.WaitGroup, stats *Stats) {
	defer wg.Done()
	for r := range s.results {
		stats.Total.Add(1)
		stats.ByCode[r.StatusCode]++

		if r.Error != nil {
			stats.Errors.Add(1)
			if !s.quiet {
				fmt.Fprintf(s.writer, "  %s  %s  %s\n",
					output.Colorize("ERR ", output.Red),
					output.DimText(r.Path),
					r.Error.Error(),
				)
			}
			continue
		}

		// Filtering
		if s.hide404 && r.StatusCode == 404 {
			continue
		}
		if s.hide403 && r.StatusCode == 403 {
			continue
		}
		if len(s.statusFilter) > 0 && !s.statusFilter[r.StatusCode] {
			continue
		}

		s.printResult(r)
	}
}

func (s *Scanner) printResult(r Result) {
	statusStr := fmt.Sprintf("%d", r.StatusCode)
	statusColor := output.StatusColor(r.StatusCode)

	sizeStr := formatSize(r.ContentLen)
	timeStr := fmt.Sprintf("%.0fms", float64(r.Duration.Microseconds())/1000.0)

	pathStr := r.Path
	if r.RedirectURL != "" {
		pathStr = fmt.Sprintf("%s %s %s", r.Path, output.Colorize("→", output.Dim), output.Colorize(r.RedirectURL, output.Cyan))
	}

	fmt.Fprintf(s.writer, "  %s  %s  %s  %s\n",
		output.Colorize(fmt.Sprintf("%-6s", statusStr), statusColor, output.Bold),
		output.Colorize(fmt.Sprintf("%-6s", sizeStr), output.Dim),
		output.Colorize(fmt.Sprintf("%-6s", timeStr), output.Dim),
		pathStr,
	)
}

func (s *Scanner) feedPaths(wordlist io.Reader) {
	scanner := newLineScanner(wordlist)
	for scanner.Scan() {
		word := strings.TrimSpace(scanner.Text())
		if word == "" || strings.HasPrefix(word, "#") {
			continue
		}
		word = strings.TrimPrefix(word, "/")

		// Base word
		s.paths <- "/" + word

		// Extensions
		for _, ext := range s.extensions {
			ext = strings.TrimPrefix(ext, ".")
			s.paths <- "/" + word + "." + ext
		}
	}
}

func (s *Scanner) printSummary(stats *Stats) {
	if s.quiet {
		return
	}

	fmt.Fprintf(s.writer, "\n%s\n", output.BoldText("Summary"))
	fmt.Fprintf(s.writer, "  Total: %d paths in %s\n", stats.Total.Load(), stats.Elapsed.Round(time.Millisecond))

	// Sort by code
	codes := []int{200, 301, 302, 307, 400, 401, 403, 404, 405, 500, 502, 503}
	for _, code := range codes {
		if count, ok := stats.ByCode[code]; ok && count > 0 {
			fmt.Fprintf(s.writer, "  %s: %d\n",
				output.Colorize(fmt.Sprintf("%d", code), output.StatusColor(code)),
				count,
			)
		}
	}

	// Other codes
	for code, count := range stats.ByCode {
		found := false
		for _, c := range codes {
			if c == code {
				found = true
				break
			}
		}
		if !found && count > 0 {
			fmt.Fprintf(s.writer, "  %s: %d\n",
				output.Colorize(fmt.Sprintf("%d", code), output.StatusColor(code)),
				count,
			)
		}
	}

	if stats.Errors.Load() > 0 {
		fmt.Fprintf(s.writer, "  %s: %d\n",
			output.Colorize("Errors", output.Red),
			stats.Errors.Load(),
		)
	}
	fmt.Fprintln(s.writer)
}

// Helpers

type lineScanner struct {
	scanner *stringLineScanner
}

type stringLineScanner struct {
	lines []string
	idx   int
}

func newLineScanner(r io.Reader) *lineScanner {
	data, err := io.ReadAll(r)
	if err != nil {
		return &lineScanner{scanner: &stringLineScanner{lines: nil}}
	}
	return &lineScanner{
		scanner: &stringLineScanner{
			lines: splitLines(string(data)),
			idx:   -1,
		},
	}
}

func (s *lineScanner) Scan() bool {
	s.scanner.idx++
	return s.scanner.idx < len(s.scanner.lines)
}

func (s *lineScanner) Text() string {
	return s.scanner.lines[s.scanner.idx]
}

func splitLines(s string) []string {
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

func formatSize(n int64) string {
	if n <= 0 {
		return "0"
	}
	switch {
	case n < 1024:
		return fmt.Sprintf("%db", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fk", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1fM", float64(n)/(1024*1024))
	}
}
