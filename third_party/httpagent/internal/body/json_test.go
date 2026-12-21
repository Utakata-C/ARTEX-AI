package body

import (
	"os"
	"path/filepath"
	"testing"
)

func TestJSONFileAcceptsUTF8BOM(t *testing.T) {
	// Notepad, PowerShell's Out-File and several IDEs write a UTF-8 BOM.
	dir := t.TempDir()
	path := filepath.Join(dir, "body.json")
	content := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"name":"测试","n":1}`)...)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	provider, err := NewJSONFileBody(path)
	if err != nil {
		t.Fatalf("JSON file with BOM was rejected: %v", err)
	}

	got := jsonBodyString(t, provider)
	if got != `{"name":"测试","n":1}` {
		t.Fatalf("BOM was not stripped: %q", got)
	}
}

func TestJSONFileAllowsTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "body.json")
	if err := os.WriteFile(path, []byte("{\"a\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	provider, err := NewJSONFileBody(path)
	if err != nil {
		t.Fatalf("trailing newline was rejected: %v", err)
	}
	if got := jsonBodyString(t, provider); got != "{\"a\":1}" {
		t.Fatalf("newline should be trimmed, got %q", got)
	}
}

func TestJSONFileRejectsTrailingContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "body.json")
	if err := os.WriteFile(path, []byte(`{"a":1}{"b":2}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := NewJSONFileBody(path); err == nil {
		t.Fatal("expected concatenated JSON values to be rejected")
	}
}

func TestJSONStringValidation(t *testing.T) {
	if _, err := NewJSONBody(`{"a":1}`); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
	if _, err := NewJSONBody(`{a:1}`); err == nil {
		t.Fatal("malformed JSON accepted")
	}
}

// jsonBodyString reads the provider's rendered body for assertions.
func jsonBodyString(t *testing.T, provider *JSONBody) string {
	t.Helper()
	reader, err := provider.Body()
	if err != nil {
		t.Fatalf("Body failed: %v", err)
	}
	data := make([]byte, 4096)
	n, _ := reader.Read(data)
	return string(data[:n])
}
