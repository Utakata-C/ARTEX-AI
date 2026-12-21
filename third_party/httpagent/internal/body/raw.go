package body

import (
	"io"
	"strings"
)

// RawBody is a simple string body provider.
type RawBody struct {
	data string
}

// NewRawBody creates a raw text body provider.
func NewRawBody(data string) (*RawBody, error) {
	return &RawBody{data: data}, nil
}

// ContentType returns application/x-www-form-urlencoded (matches curl -d behavior).
func (r *RawBody) ContentType() string {
	return "application/x-www-form-urlencoded"
}

// Body returns the data as a reader.
func (r *RawBody) Body() (io.Reader, error) {
	return strings.NewReader(r.data), nil
}

// ContentLength returns the body length.
func (r *RawBody) ContentLength() int64 {
	return int64(len(r.data))
}
