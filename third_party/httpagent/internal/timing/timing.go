package timing

import (
	"fmt"
	"strings"
	"time"

	"httpagent/internal/output"
	"httpagent/pkg/model"
)

// Tracker wraps timing measurement for an HTTP request.
type Tracker struct {
	Stats *model.TimingStats
}

// NewTracker creates a new timing tracker.
func NewTracker() *Tracker {
	return &Tracker{
		Stats: &model.TimingStats{},
	}
}

// FormatStats formats the timing statistics as a human-readable string.
func FormatStats(stats *model.TimingStats) string {
	if stats == nil {
		return ""
	}

	var out strings.Builder

	labelColor := output.Dim
	valueColor := output.Yellow

	out.WriteString(output.Colorize("\n── Timing ───────────────────────────────\n", output.Dim))

	rows := []struct {
		label string
		value time.Duration
	}{
		{"DNS Lookup       ", stats.DNSLookup},
		{"TCP Connection   ", stats.TCPConnection},
		{"TLS Handshake    ", stats.TLSHandshake},
		{"Server Processing", stats.ServerProcessing},
		{"Time to First Byte", stats.TimeToFirstByte},
	}

	for _, row := range rows {
		out.WriteString(output.Colorize(row.label, labelColor))
		out.WriteString(" ")
		out.WriteString(output.Colorize(formatDuration(row.value), valueColor))
		out.WriteString("\n")
	}

	// Total
	out.WriteString(output.Colorize("──────────────────────────────────────────\n", output.Dim))
	out.WriteString(output.Colorize("Total            ", output.Bold+output.White))
	out.WriteString(output.Colorize(formatDuration(stats.Total), output.Bold+output.Yellow))
	out.WriteString("\n")

	return out.String()
}

// formatDuration formats a duration in a human-readable way.
func formatDuration(d time.Duration) string {
	if d == 0 {
		return "0s"
	}

	switch {
	case d < time.Microsecond:
		return fmt.Sprintf("%dns", d.Nanoseconds())
	case d < time.Millisecond:
		return fmt.Sprintf("%.1fµs", float64(d.Nanoseconds())/1000.0)
	case d < time.Second:
		return fmt.Sprintf("%.1fms", float64(d.Nanoseconds())/1000000.0)
	default:
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
}
