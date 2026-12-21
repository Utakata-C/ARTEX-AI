package body

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"httpagent/pkg/model"
)

func TestFormKeepsDuplicateFields(t *testing.T) {
	form, err := NewFormBody([]string{"tag=a", "tag=b", "other=1"})
	if err != nil {
		t.Fatalf("NewFormBody failed: %v", err)
	}
	reader, _ := form.Body()
	data, _ := io.ReadAll(reader)
	if got := string(data); got != "other=1&tag=a&tag=b" {
		t.Fatalf("duplicate form values lost: %s", got)
	}
}

func TestFormRejectsMalformedField(t *testing.T) {
	if _, err := NewFormBody([]string{"novalue"}); err == nil {
		t.Fatal("expected an error for a field without '='")
	}
}

func TestMultipartContentLengthMatchesBody(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "payload.bin")
	content := strings.Repeat("x", 4096)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	mp, err := NewMultipartBody([]string{"field=value"}, []string{"file@" + path})
	if err != nil {
		t.Fatalf("NewMultipartBody failed: %v", err)
	}

	reader, err := mp.Body()
	if err != nil {
		t.Fatalf("Body failed: %v", err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}

	if int64(len(data)) != mp.ContentLength() {
		t.Fatalf("Content-Length %d does not match body size %d", mp.ContentLength(), len(data))
	}
	if !strings.Contains(string(data), content) {
		t.Fatal("file contents missing from multipart body")
	}
}

func TestMultipartBodyIsReplayable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "payload.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	mp, err := NewMultipartBody(nil, []string{"file@" + path})
	if err != nil {
		t.Fatalf("NewMultipartBody failed: %v", err)
	}

	for attempt := 0; attempt < 2; attempt++ {
		reader, err := mp.Body()
		if err != nil {
			t.Fatalf("Body attempt %d failed: %v", attempt, err)
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("read attempt %d failed: %v", attempt, err)
		}
		if !strings.Contains(string(data), "hello") {
			t.Fatalf("attempt %d lost file contents", attempt)
		}
	}
}

func TestMultipartRejectsMissingFile(t *testing.T) {
	if _, err := NewMultipartBody(nil, []string{"file@" + filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Fatal("expected an error for a missing upload file")
	}
}

func TestRawBodyProviderPreservesBytes(t *testing.T) {
	opts := model.DefaultOptions()
	opts.Method = "POST"
	opts.RawBody = []byte{0x00, 0xff, 0x10}

	provider, err := NewBodyProvider(opts)
	if err != nil {
		t.Fatalf("NewBodyProvider failed: %v", err)
	}
	reader, _ := provider.Body()
	data, _ := io.ReadAll(reader)
	if string(data) != string(opts.RawBody) {
		t.Fatalf("raw body altered: %v", data)
	}
	if provider.ContentType() != "" {
		t.Fatalf("raw body must not impose a Content-Type, got %q", provider.ContentType())
	}
}

func TestConflictingBodySources(t *testing.T) {
	opts := model.DefaultOptions()
	opts.Method = "POST"
	opts.Data = "a"
	opts.JSONData = `{"b":1}`
	if _, err := NewBodyProvider(opts); err == nil {
		t.Fatal("expected an error for conflicting body sources")
	}
}

func TestNoBodyForGET(t *testing.T) {
	opts := model.DefaultOptions()
	provider, err := NewBodyProvider(opts)
	if err != nil {
		t.Fatalf("NewBodyProvider failed: %v", err)
	}
	if provider != nil {
		t.Fatal("expected no body provider for a plain GET")
	}
}
