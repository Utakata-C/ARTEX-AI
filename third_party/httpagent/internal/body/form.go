package body

import (
	"bytes"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// FormBody is a URL-encoded form body provider.
type FormBody struct {
	data string
}

// NewFormBody creates a URL-encoded form body from key=value pairs.
// Repeated names are preserved in order (as url.Values.Add does), so
// "-F tag=a -F tag=b" sends both values the way curl does.
func NewFormBody(fields []string) (*FormBody, error) {
	values := url.Values{}
	for _, f := range fields {
		parts := strings.SplitN(f, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("form field requires 'name=value' format, got: %s", f)
		}
		values.Add(parts[0], parts[1])
	}
	return &FormBody{data: values.Encode()}, nil
}

// ContentType returns application/x-www-form-urlencoded.
func (f *FormBody) ContentType() string {
	return "application/x-www-form-urlencoded"
}

// Body returns the form data as a reader.
func (f *FormBody) Body() (io.Reader, error) {
	return strings.NewReader(f.data), nil
}

// ContentLength returns the body length.
func (f *FormBody) ContentLength() int64 {
	return int64(len(f.data))
}

// BytesBody carries an already-rendered request body (for example the payload
// of a pasted raw HTTP request) without re-encoding it.
type BytesBody struct {
	data        []byte
	contentType string
}

// NewBytesBody wraps raw bytes with an optional Content-Type. An empty
// contentType leaves the header untouched (the caller may already have set one).
func NewBytesBody(data []byte, contentType string) *BytesBody {
	return &BytesBody{data: data, contentType: contentType}
}

// ContentType returns the configured content type, which may be empty.
func (b *BytesBody) ContentType() string { return b.contentType }

// Body returns the bytes as a reader.
func (b *BytesBody) Body() (io.Reader, error) {
	return bytes.NewReader(b.data), nil
}

// ContentLength returns the body length.
func (b *BytesBody) ContentLength() int64 { return int64(len(b.data)) }
