package body

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"
	"strings"
)

// MultipartBody is a multipart/form-data body provider for file uploads.
//
// The body is streamed through an io.Pipe instead of being buffered, so large
// uploads do not need to fit in memory and every replay of the body (retries,
// redirects, cookie re-sends) gets a fresh copy of the file contents.
type MultipartBody struct {
	fields   []string
	files    []string
	boundary string
	length   int64
}

// NewMultipartBody creates a multipart form data body from fields and file uploads.
func NewMultipartBody(fields []string, files []string) (*MultipartBody, error) {
	// Validate the field/file syntax up front so errors surface before dialling.
	for _, f := range fields {
		if !strings.Contains(f, "=") {
			return nil, fmt.Errorf("form field requires 'name=value' format, got: %s", f)
		}
	}

	boundary, err := newBoundary()
	if err != nil {
		return nil, err
	}

	m := &MultipartBody{fields: fields, files: files, boundary: boundary}
	length, err := m.computeLength()
	if err != nil {
		return nil, err
	}
	m.length = length
	return m, nil
}

// newBoundary derives a multipart boundary from a random writer.
func newBoundary() (string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	boundary := w.Boundary()
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("failed to create multipart writer: %w", err)
	}
	return boundary, nil
}

// filePart describes one parsed "-form-file field@path" specification.
type filePart struct {
	fieldName string
	path      string
}

// parseFileSpec splits "fieldname@filepath" (optionally with a ;type= suffix).
func parseFileSpec(spec string) (*filePart, error) {
	atIdx := strings.Index(spec, "@")
	if atIdx <= 0 {
		return nil, fmt.Errorf("file upload requires 'fieldname@filepath' format, got: %s", spec)
	}
	fieldName := spec[:atIdx]
	filePath := spec[atIdx+1:]

	// Strip optional ;type=mime suffix (only strip if it matches the pattern)
	if semiIdx := strings.LastIndex(filePath, ";type="); semiIdx >= 0 {
		filePath = filePath[:semiIdx]
	}
	if filePath == "" {
		return nil, fmt.Errorf("file upload requires a path, got: %s", spec)
	}
	return &filePart{fieldName: fieldName, path: filePath}, nil
}

// computeLength calculates the exact Content-Length of the multipart body by
// rendering every boundary and header and counting the file sizes, without
// reading the file contents.
func (m *MultipartBody) computeLength() (int64, error) {
	cw := &countWriter{}
	w := multipart.NewWriter(cw)
	if err := w.SetBoundary(m.boundary); err != nil {
		return 0, fmt.Errorf("failed to set multipart boundary: %w", err)
	}

	for _, f := range m.fields {
		parts := strings.SplitN(f, "=", 2)
		if err := w.WriteField(parts[0], parts[1]); err != nil {
			return 0, fmt.Errorf("failed to write field %q: %w", parts[0], err)
		}
	}

	for _, spec := range m.files {
		part, err := parseFileSpec(spec)
		if err != nil {
			return 0, err
		}
		info, err := os.Stat(part.path)
		if err != nil {
			return 0, fmt.Errorf("failed to stat file %q: %w", part.path, err)
		}
		if info.IsDir() {
			return 0, fmt.Errorf("%q is a directory, not a file", part.path)
		}
		dst, err := w.CreateFormFile(part.fieldName, filepath.Base(part.path))
		if err != nil {
			return 0, fmt.Errorf("failed to create form file: %w", err)
		}
		if _, err := io.CopyN(dst, zeroReader{}, info.Size()); err != nil {
			return 0, fmt.Errorf("failed to size file %q: %w", part.path, err)
		}
	}

	if err := w.Close(); err != nil {
		return 0, fmt.Errorf("failed to finalize multipart boundary: %w", err)
	}
	return cw.n, nil
}

// countWriter counts the bytes written to it.
type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

// zeroReader yields zero bytes indefinitely; it is only used to measure sizes.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

// ContentType returns multipart/form-data with boundary.
func (m *MultipartBody) ContentType() string {
	return "multipart/form-data; boundary=" + m.boundary
}

// Body streams the multipart payload. Each call opens the files again so the
// body can be replayed for redirects and retries.
func (m *MultipartBody) Body() (io.Reader, error) {
	pr, pw := io.Pipe()

	go func() {
		w := multipart.NewWriter(pw)
		if err := w.SetBoundary(m.boundary); err != nil {
			pw.CloseWithError(fmt.Errorf("failed to set multipart boundary: %w", err))
			return
		}

		for _, f := range m.fields {
			parts := strings.SplitN(f, "=", 2)
			if err := w.WriteField(parts[0], parts[1]); err != nil {
				pw.CloseWithError(fmt.Errorf("failed to write field %q: %w", parts[0], err))
				return
			}
		}

		for _, spec := range m.files {
			part, err := parseFileSpec(spec)
			if err != nil {
				pw.CloseWithError(err)
				return
			}
			if err := writeFilePart(w, part); err != nil {
				pw.CloseWithError(err)
				return
			}
		}

		pw.CloseWithError(w.Close())
	}()

	return pr, nil
}

// writeFilePart copies one file into the multipart stream, closing it afterwards.
func writeFilePart(w *multipart.Writer, part *filePart) error {
	file, err := os.Open(part.path)
	if err != nil {
		return fmt.Errorf("failed to open file %q: %w", part.path, err)
	}
	defer file.Close()

	dst, err := w.CreateFormFile(part.fieldName, filepath.Base(part.path))
	if err != nil {
		return fmt.Errorf("failed to create form file: %w", err)
	}
	// Use a buffered copy to keep syscall overhead low on large files.
	if _, err := io.Copy(dst, bufio.NewReaderSize(file, 64*1024)); err != nil {
		return fmt.Errorf("failed to copy file content: %w", err)
	}
	return nil
}

// ContentLength returns the body length.
func (m *MultipartBody) ContentLength() int64 {
	return m.length
}
