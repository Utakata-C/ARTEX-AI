package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"httpagent/pkg/model"
)

// TableFormatter formats response body as a table.
// Works for a JSON array of objects, or a single JSON object (rendered as
// key/value rows). Non-JSON or non-tabular bodies fall back to raw output.
type TableFormatter struct{}

func (t *TableFormatter) Name() string { return "table" }

func (t *TableFormatter) Format(resp *model.ResponseSummary) (string, error) {
	if resp == nil || len(resp.Body) == 0 {
		return "", nil
	}

	rows, headers, ok := parseJSONTable(resp.Body)
	if !ok || len(headers) == 0 {
		// Fall back to raw
		raw := &RawFormatter{}
		return raw.Format(resp)
	}

	return renderTable(headers, rows), nil
}

// parseJSONTable parses a JSON array of objects, a single object, or an object
// containing a single array property (the common {"data":[...]} API envelope).
func parseJSONTable(data []byte) ([]map[string]string, []string, bool) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	var parsed interface{}
	if err := decoder.Decode(&parsed); err != nil {
		return nil, nil, false
	}

	switch v := parsed.(type) {
	case []interface{}:
		return tabulateRecords(v)
	case map[string]interface{}:
		// Prefer a single array-of-objects property as the table body.
		for _, key := range sortedKeys(v) {
			if arr, ok := v[key].([]interface{}); ok && len(arr) > 0 {
				if rows, headers, ok := tabulateRecords(arr); ok {
					return rows, headers, true
				}
			}
		}
		// Otherwise render the object itself as key/value rows.
		headers := []string{"Key", "Value"}
		var rows []map[string]string
		for _, key := range sortedKeys(v) {
			rows = append(rows, map[string]string{
				"Key":   key,
				"Value": scalarString(v[key]),
			})
		}
		if len(rows) == 0 {
			return nil, nil, false
		}
		return rows, headers, true
	default:
		return nil, nil, false
	}
}

// tabulateRecords converts an array whose elements are objects into table rows.
// The column order follows the order keys first appear in the payload.
func tabulateRecords(items []interface{}) ([]map[string]string, []string, bool) {
	if len(items) == 0 {
		return nil, nil, false
	}

	var headers []string
	seen := make(map[string]bool)
	rows := make([]map[string]string, 0, len(items))

	for _, item := range items {
		obj, ok := item.(map[string]interface{})
		if !ok {
			return nil, nil, false
		}
		row := make(map[string]string, len(obj))
		for _, key := range sortedKeys(obj) {
			if !seen[key] {
				seen[key] = true
				headers = append(headers, key)
			}
			row[key] = scalarString(obj[key])
		}
		rows = append(rows, row)
	}

	return rows, headers, true
}

// sortedKeys returns the map's keys in deterministic order. JSON decoding into
// map[string]interface{} loses the original key order, so keys are sorted to
// keep output stable between runs.
func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// scalarString renders a JSON value as a single table cell.
func scalarString(v interface{}) string {
	switch value := v.(type) {
	case nil:
		return ""
	case string:
		return value
	case json.Number:
		return value.String()
	case bool:
		if value {
			return "true"
		}
		return "false"
	default:
		b, err := json.Marshal(value)
		if err != nil {
			return fmt.Sprint(value)
		}
		return string(b)
	}
}

// cellWidth is the maximum visible width of a column before truncation.
const cellWidth = 60

// renderTable renders an ASCII table with aligned columns.
func renderTable(headers []string, rows []map[string]string) string {
	if len(headers) == 0 {
		return ""
	}

	// Pre-truncate cells so the width calculation matches what is printed, and
	// account for the zero width of ANSI escape sequences in coloured cells.
	cells := make([][]string, len(rows))
	widths := make(map[string]int, len(headers))
	for _, h := range headers {
		widths[h] = displayWidth(h)
	}
	for i, row := range rows {
		cells[i] = make([]string, len(headers))
		for j, h := range headers {
			val := truncate(row[h], cellWidth)
			cells[i][j] = val
			if w := displayWidth(val); w > widths[h] {
				widths[h] = w
			}
		}
	}

	var out strings.Builder

	writeBorder := func(left, mid, right string) {
		out.WriteString(left)
		for i, h := range headers {
			out.WriteString(strings.Repeat("─", widths[h]+2))
			if i < len(headers)-1 {
				out.WriteString(mid)
			}
		}
		out.WriteString(right)
		out.WriteString("\n")
	}

	writeRow := func(values []string, bold bool) {
		out.WriteString("│")
		for i, h := range headers {
			cell := values[i]
			if bold {
				cell = BoldText(cell)
			}
			padding := widths[h] - displayWidth(values[i])
			out.WriteString(" " + cell + strings.Repeat(" ", padding) + " │")
		}
		out.WriteString("\n")
	}

	writeBorder("┌", "┬", "┐")
	writeRow(headers, true)
	writeBorder("├", "┼", "┤")
	for _, values := range cells {
		writeRow(values, false)
	}
	writeBorder("└", "┴", "┘")

	return out.String()
}

// truncate shortens s to maxLen visible characters, appending an ellipsis.
func truncate(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 1 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-1]) + "…"
}

// displayWidth counts visible runes, skipping ANSI escape sequences.
func displayWidth(s string) int {
	width := 0
	inEscape := false
	for _, r := range s {
		switch {
		case inEscape:
			if r == 'm' {
				inEscape = false
			}
		case r == '\x1b':
			inEscape = true
		default:
			width++
		}
	}
	return width
}
