package output

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// ANSI escape codes for terminal colors.
const (
	Reset   = "\033[0m"
	Bold    = "\033[1m"
	Dim     = "\033[2m"
	Italic  = "\033[3m"

	Black   = "\033[30m"
	Red     = "\033[31m"
	Green   = "\033[32m"
	Yellow  = "\033[33m"
	Blue    = "\033[34m"
	Magenta = "\033[35m"
	Cyan    = "\033[36m"
	White   = "\033[37m"

	BgRed    = "\033[41m"
	BgGreen  = "\033[42m"
	BgYellow = "\033[43m"
	BgBlue   = "\033[44m"
)

// ColorMode controls whether ANSI colors are emitted.
type ColorMode int

const (
	ColorAuto ColorMode = iota
	ColorAlways
	ColorNever
)

var currentMode ColorMode
var modeDetected bool

// DetectColorMode determines whether colors should be used based on terminal detection.
func DetectColorMode(mode string) ColorMode {
	switch strings.ToLower(mode) {
	case "always":
		return ColorAlways
	case "never":
		return ColorNever
	default: // "auto"
		return detectAuto()
	}
}

func detectAuto() ColorMode {
	// Check NO_COLOR environment variable
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return ColorNever
	}

	// Check if TERM is set and is a color terminal
	if termVar := os.Getenv("TERM"); termVar == "dumb" {
		return ColorNever
	}

	// Check if stdout is a terminal
	if term.IsTerminal(int(os.Stdout.Fd())) {
		return ColorAlways
	}

	return ColorNever
}

// SetMode sets the global color mode.
func SetMode(mode ColorMode) {
	currentMode = mode
	modeDetected = true
}

// GetMode returns the current color mode.
func GetMode() ColorMode {
	if !modeDetected {
		currentMode = DetectColorMode("auto")
		modeDetected = true
	}
	return currentMode
}

// IsColorEnabled returns true if colors should be emitted.
func IsColorEnabled() bool {
	return GetMode() != ColorNever
}

// Colorize wraps text in ANSI color codes if color is enabled.
func Colorize(text string, codes ...string) string {
	if !IsColorEnabled() {
		return text
	}
	prefix := strings.Join(codes, "")
	return prefix + text + Reset
}

// StatusColor returns the appropriate color for an HTTP status code.
func StatusColor(code int) string {
	switch {
	case code >= 200 && code < 300:
		return Green
	case code >= 300 && code < 400:
		return Yellow
	case code >= 400 && code < 500:
		return Red
	case code >= 500:
		return Red + Bold
	default:
		return White
	}
}

// StatusText returns a colored status string like "200 OK".
func StatusText(code int, status string) string {
	// If status already contains the code, just use it as-is
	// e.g., "200 OK" → colored "200 OK"
	color := StatusColor(code)
	return Colorize(status, color, Bold)
}

// KeyColor returns the color for JSON keys.
func KeyColor() string {
	return Cyan
}

// StringColor returns the color for string values.
func StringColor() string {
	return Green
}

// NumberColor returns the color for numeric values.
func NumberColor() string {
	return Yellow
}

// BoolColor returns the color for boolean values.
func BoolColor() string {
	return Magenta
}

// NullColor returns the color for null values.
func NullColor() string {
	return Dim + White
}

// DurationColor returns the color for timing/duration values.
func DurationColor() string {
	return Yellow
}

// LabelColor returns the color for section labels.
func LabelColor() string {
	return Blue + Bold
}

// ErrorColor returns the color for error messages.
func ErrorColor() string {
	return Red + Bold
}

// BoldText wraps text with bold.
func BoldText(text string) string {
	return Colorize(text, Bold)
}

// DimText wraps text with dim.
func DimText(text string) string {
	return Colorize(text, Dim)
}

// Stderr writes a colored message to stderr.
func Stderr(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintln(os.Stderr, msg)
}
