package body

import (
	"fmt"
	"io"

	"httpagent/pkg/model"
)

// BodyProvider is the interface for building HTTP request bodies.
type BodyProvider interface {
	// ContentType returns the Content-Type header value.
	ContentType() string

	// Body returns the body as an io.Reader.
	Body() (io.Reader, error)

	// ContentLength returns the body size in bytes, or -1 if unknown.
	ContentLength() int64
}

// NewBodyProvider creates the appropriate BodyProvider from options.
func NewBodyProvider(opts model.Options) (BodyProvider, error) {
	// Count how many body sources are specified
	sources := 0
	if opts.JSONData != "" {
		sources++
	}
	if opts.JSONFile != "" {
		sources++
	}
	if len(opts.FormData) > 0 || len(opts.FormFile) > 0 {
		sources++
	}
	if opts.Data != "" {
		sources++
	}
	if opts.DataFile != "" {
		sources++
	}
	if len(opts.RawBody) > 0 {
		sources++
	}

	if sources > 1 {
		return nil, fmt.Errorf("conflicting body sources: only one of --json, --form, --data, --data-file, --json-file, --form-file can be used")
	}

	// Determine the body provider
	if len(opts.RawBody) > 0 {
		// Raw request bodies keep their exact bytes and their own Content-Type
		// header (already added from the parsed request).
		return NewBytesBody(opts.RawBody, ""), nil
	}
	if opts.JSONData != "" {
		return NewJSONBody(opts.JSONData)
	}
	if opts.JSONFile != "" {
		return NewJSONFileBody(opts.JSONFile)
	}
	if len(opts.FormFile) > 0 {
		return NewMultipartBody(opts.FormData, opts.FormFile)
	}
	if len(opts.FormData) > 0 {
		return NewFormBody(opts.FormData)
	}
	if opts.Data != "" {
		return NewRawBody(opts.Data)
	}
	if opts.DataFile != "" {
		return NewBinaryBody(opts.DataFile)
	}

	// No body for GET, HEAD, etc.
	return nil, nil
}
