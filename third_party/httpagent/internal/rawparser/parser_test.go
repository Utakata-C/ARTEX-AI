package rawparser

import (
	"strings"
	"testing"
)

func TestParseLowercaseHost(t *testing.T) {
	parsed, err := ParseString("GET /get HTTP/1.1\r\nhost: example.com\r\n\r\n")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	url, err := parsed.BuildURL("https")
	if err != nil {
		t.Fatalf("BuildURL failed: %v", err)
	}
	if url != "https://example.com/get" {
		t.Fatalf("unexpected URL: %s", url)
	}
}

func TestParseDuplicateHeaders(t *testing.T) {
	parsed, err := ParseString("GET / HTTP/1.1\r\nHost: example.com\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	values := parsed.HeaderValues("cookie")
	if len(values) != 2 || values[0] != "a=1" || values[1] != "b=2" {
		t.Fatalf("duplicate header values lost: %#v", values)
	}
	lines := parsed.HeaderLines()
	cookies := 0
	for _, line := range lines {
		if strings.HasPrefix(strings.ToLower(line), "cookie:") {
			cookies++
		}
	}
	if cookies != 2 {
		t.Fatalf("expected 2 Cookie header lines, got %d (%v)", cookies, lines)
	}
}

func TestParseBinaryBodyKeepsBytes(t *testing.T) {
	raw := []byte("POST /post HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/octet-stream\r\nContent-Length: 4\r\n\r\n\x00\x01\xff\xfe")
	parsed, err := Parse(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	want := []byte{0x00, 0x01, 0xff, 0xfe}
	if string(parsed.Body) != string(want) {
		t.Fatalf("binary body altered: %v", parsed.Body)
	}
}

func TestParseTrailingNewlineTrimmed(t *testing.T) {
	// A pasted JSON body followed by a newline must not grow by the newline.
	raw := "POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\n\r\n{\"a\":1}\n"
	parsed, err := ParseString(raw)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if string(parsed.Body) != `{"a":1}` {
		t.Fatalf("unexpected body: %q", parsed.Body)
	}
}

func TestParseAbsoluteFormTarget(t *testing.T) {
	parsed, err := ParseString("GET http://example.com:8080/path?q=1 HTTP/1.1\r\nHost: example.com:8080\r\n\r\n")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	url, err := parsed.BuildURL("https")
	if err != nil {
		t.Fatalf("BuildURL failed: %v", err)
	}
	if url != "http://example.com:8080/path?q=1" {
		t.Fatalf("absolute target mishandled: %s", url)
	}
}

func TestBuildURLRequiresHost(t *testing.T) {
	parsed, err := ParseString("GET / HTTP/1.1\r\n\r\n")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if _, err := parsed.BuildURL("https"); err == nil {
		t.Fatal("expected an error for a request without Host")
	}
}

func TestParseHeaderWithoutSpace(t *testing.T) {
	parsed, err := ParseString("GET / HTTP/1.1\r\nHost:example.com\r\nX-A:1\r\n\r\n")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if v, _ := parsed.Header("X-A"); v != "1" {
		t.Fatalf("header without space not parsed: %q", v)
	}
}

func TestParseFoldedHeader(t *testing.T) {
	parsed, err := ParseString("GET / HTTP/1.1\r\nHost: example.com\r\nX-Long: part1\r\n  part2\r\n\r\n")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if v, _ := parsed.Header("X-Long"); v != "part1 part2" {
		t.Fatalf("folded header not joined: %q", v)
	}
}
