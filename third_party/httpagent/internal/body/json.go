package body

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// JSONBody is a JSON request body provider.
type JSONBody struct {
	data string
}

// NewJSONBody creates a JSON body provider from a raw JSON string.
func NewJSONBody(data string) (*JSONBody, error) {
	if err := validateJSON([]byte(data)); err != nil {
		return nil, err
	}
	return &JSONBody{data: data}, nil
}

// NewJSONFileBody creates a JSON body provider from a file.
func NewJSONFileBody(path string) (*JSONBody, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read JSON file %q: %w", path, err)
	}

	// Editors and shells on Windows (Notepad, PowerShell's Out-File, many IDEs)
	// write a UTF-8 BOM. The server never sees the BOM in the original file, so
	// strip it before the payload is validated and forwarded.
	data = bytes.TrimPrefix(data, utf8BOM)

	if err := validateJSON(data); err != nil {
		return nil, fmt.Errorf("invalid JSON in file %q: %w", path, err)
	}
	// Leading/trailing whitespace is accepted but not forwarded: it carries no
	// meaning and would otherwise make Content-Length depend on the editor that
	// saved the file.
	return &JSONBody{data: string(bytes.TrimSpace(data))}, nil
}

// utf8BOM is the byte order mark some Windows tools prepend to UTF-8 files.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// validateJSON reports whether data is a complete, single JSON value. Leading
// and trailing whitespace (a newline appended by an editor or by `echo`) is
// accepted; any other trailing content is rejected so a truncated or
// concatenated file is not silently sent as a different payload.
func validateJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(data)))
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("invalid JSON: unexpected data after the top-level value")
	}
	return nil
}

// ContentType returns application/json.
func (j *JSONBody) ContentType() string {
	return "application/json"
}

// Body returns the JSON data as a reader.
func (j *JSONBody) Body() (io.Reader, error) {
	return strings.NewReader(j.data), nil
}

// ContentLength returns the body length.
func (j *JSONBody) ContentLength() int64 {
	return int64(len(j.data))
}
