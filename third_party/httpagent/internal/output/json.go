package output

import (
	"bytes"
	"encoding/json"
	"strings"

	"httpagent/pkg/model"
)

// JSONFormatter pretty-prints response body as colored JSON.
type JSONFormatter struct{}

func (j *JSONFormatter) Name() string { return "json" }

func (j *JSONFormatter) Format(resp *model.ResponseSummary) (string, error) {
	if resp == nil || len(resp.Body) == 0 {
		return "", nil
	}

	// Validate and pretty-print JSON
	var parsed interface{}
	decoder := json.NewDecoder(bytes.NewReader(resp.Body))
	decoder.UseNumber()
	if err := decoder.Decode(&parsed); err != nil {
		// Not valid JSON - fall back to raw
		raw := &RawFormatter{}
		return raw.Format(resp)
	}

	// Re-encode with indentation
	pretty, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		raw := &RawFormatter{}
		return raw.Format(resp)
	}

	// Apply syntax highlighting
	if IsColorEnabled() {
		return highlightJSON(string(pretty)), nil
	}

	return string(pretty), nil
}

// highlightJSON applies ANSI color syntax highlighting to JSON text.
//
// The highlighter walks the already-formatted JSON with a small state machine so
// that strings are coloured by their role: object keys cyan, values green. That
// role comes from the enclosing container and the last structural token, which
// is why a string inside an array is a value even though the previous token was
// a comma.
func highlightJSON(input string) string {
	var out strings.Builder
	out.Grow(len(input) + len(input)/4)

	// Context stack: true for object, false for array.
	var stack []bool
	expectKey := false // inside an object, a string here is a key
	_ = 0 // afterColon tracking removed: roles come from the container stack

	for i := 0; i < len(input); i++ {
		ch := input[i]

		switch {
		case ch == '"':
			// Scan the whole string literal first so escape sequences never leak
			// into the structural state machine.
			start := i
			i++
			for i < len(input) {
				if input[i] == '\\' {
					i += 2
					continue
				}
				if input[i] == '"' {
					break
				}
				i++
			}
			literal := input[start:min(i+1, len(input))]

			isKey := expectKey && len(stack) > 0 && stack[len(stack)-1]
			if isKey {
				out.WriteString(KeyColor())
				out.WriteString(literal)
				out.WriteString(Reset)
				expectKey = false
			} else {
				out.WriteString(StringColor())
				out.WriteString(literal)
				out.WriteString(Reset)
			}

		case ch == '{':
			stack = append(stack, true)
			expectKey = true
			out.WriteString(Dim + White)
			out.WriteByte(ch)
			out.WriteString(Reset)

		case ch == '[':
			stack = append(stack, false)
			expectKey = false
			out.WriteString(Dim + White)
			out.WriteByte(ch)
			out.WriteString(Reset)

		case ch == '}' || ch == ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			expectKey = len(stack) > 0 && stack[len(stack)-1]
			out.WriteString(Dim + White)
			out.WriteByte(ch)
			out.WriteString(Reset)

		case ch == ':':
			expectKey = false
			out.WriteString(Dim + White)
			out.WriteByte(ch)
			out.WriteString(Reset)

		case ch == ',':
			expectKey = len(stack) > 0 && stack[len(stack)-1]
			out.WriteString(Dim + White)
			out.WriteByte(ch)
			out.WriteString(Reset)

		case ch == 't' || ch == 'f' || ch == 'n':
			// Scalars start with a letter only for true/false/null; numbers and
			// structural characters are handled elsewhere.
			word, next := readKeyword(input, i)
			if word == "" {
				out.WriteByte(ch)
				continue
			}
			if word == "null" {
				out.WriteString(NullColor())
			} else {
				out.WriteString(BoolColor())
			}
			out.WriteString(word)
			out.WriteString(Reset)
			i = next - 1

		case ch >= '0' && ch <= '9' || ch == '-' || ch == '+' || ch == 'e' || ch == 'E' || ch == '.':
			// Consume the whole number so it is coloured in one span.
			start := i
			for i < len(input) && isNumberByte(input[i]) {
				i++
			}
			out.WriteString(NumberColor())
			out.WriteString(input[start:i])
			out.WriteString(Reset)
			i--

		default:
			out.WriteByte(ch)
		}
	}

	return out.String()
}

// readKeyword reads a JSON literal keyword at i, returning it and the index just
// past it. Unknown letters yield an empty word.
func readKeyword(input string, i int) (string, int) {
	for _, kw := range []string{"true", "false", "null"} {
		if strings.HasPrefix(input[i:], kw) {
			return kw, i + len(kw)
		}
	}
	return "", i
}

// isNumberByte reports whether ch can appear inside a JSON number.
func isNumberByte(ch byte) bool {
	return ch >= '0' && ch <= '9' || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E'
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ensure json package reference
var _ = json.Valid
