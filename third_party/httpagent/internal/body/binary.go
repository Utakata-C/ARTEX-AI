package body

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// BinaryBody is a raw request-body file provider.
type BinaryBody struct {
	path        string
	size        int64
	contentType string
}

// NewBinaryBody creates a file body provider from a file path.
// The Content-Type is guessed from the file extension when possible so that a
// "--data-file payload.json" request is not silently sent as octet-stream.
func NewBinaryBody(path string) (*BinaryBody, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("failed to stat file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory, not a file", path)
	}
	return &BinaryBody{path: path, size: info.Size(), contentType: guessContentType(path)}, nil
}

// guessContentType maps common body-file extensions to media types. Anything
// unrecognised stays application/octet-stream.
func guessContentType(path string) string {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".json"):
		return "application/json"
	case strings.HasSuffix(lower, ".xml"):
		return "application/xml"
	case strings.HasSuffix(lower, ".txt"), strings.HasSuffix(lower, ".html"), strings.HasSuffix(lower, ".htm"):
		return "text/plain; charset=utf-8"
	case strings.HasSuffix(lower, ".csv"):
		return "text/csv; charset=utf-8"
	case strings.HasSuffix(lower, ".yaml"), strings.HasSuffix(lower, ".yml"):
		return "application/yaml"
	case strings.HasSuffix(lower, ".js"):
		return "application/javascript"
	case strings.HasSuffix(lower, ".png"):
		return "image/png"
	case strings.HasSuffix(lower, ".jpg"), strings.HasSuffix(lower, ".jpeg"):
		return "image/jpeg"
	case strings.HasSuffix(lower, ".gif"):
		return "image/gif"
	case strings.HasSuffix(lower, ".pdf"):
		return "application/pdf"
	case strings.HasSuffix(lower, ".zip"):
		return "application/zip"
	default:
		return "application/octet-stream"
	}
}

// ContentType returns the media type guessed from the file extension.
func (b *BinaryBody) ContentType() string {
	return b.contentType
}

// Body returns an open file reader.
func (b *BinaryBody) Body() (io.Reader, error) {
	f, err := os.Open(b.path)
	if err != nil {
		return nil, fmt.Errorf("failed to open file %q: %w", b.path, err)
	}
	return f, nil
}

// ContentLength returns the file size.
func (b *BinaryBody) ContentLength() int64 {
	return b.size
}
