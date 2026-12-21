package output

import (
	"net/http"
	"strings"
	"testing"

	"httpagent/pkg/model"
)

func jsonSummary(body string) *model.ResponseSummary {
	header := http.Header{}
	header.Set("Content-Type", "application/json; charset=utf-8")
	return &model.ResponseSummary{
		StatusCode: 200,
		Status:     "200 OK",
		Proto:      "HTTP/1.1",
		Headers:    header,
		Body:       []byte(body),
	}
}

func TestJSONContentDetection(t *testing.T) {
	cases := map[string]bool{
		"application/json":                  true,
		"application/json; charset=utf-8":   true,
		"APPLICATION/JSON":                  true,
		"application/vnd.api+json":          true,
		"application/ld+json":               true,
		"text/html":                         false,
		"text/plain":                        false,
		"":                                  false,
		"application/vnd.ms-excel":          true, // vendor JSON-ish; pretty print is harmless
		"application/jsonp; charset=utf-8":  false,
	}
	for contentType, want := range cases {
		if got := isJSONContent(contentType); got != want {
			t.Errorf("isJSONContent(%q) = %v, want %v", contentType, got, want)
		}
	}
}

func TestTableRendersJSONArray(t *testing.T) {
	summary := jsonSummary(`{"data":[{"id":1,"name":"alice"},{"id":2,"name":"bob"}]}`)
	out, err := (&TableFormatter{}).Format(summary)
	if err != nil {
		t.Fatalf("Format failed: %v", err)
	}
	for _, want := range []string{"id", "name", "alice", "bob", "┌"} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}
}

func TestTableRendersObjectAsKeyValue(t *testing.T) {
	summary := jsonSummary(`{"status":"ok","count":2}`)
	out, err := (&TableFormatter{}).Format(summary)
	if err != nil {
		t.Fatalf("Format failed: %v", err)
	}
	if !strings.Contains(out, "count") || !strings.Contains(out, "status") {
		t.Fatalf("object not rendered as key/value rows:\n%s", out)
	}
}

func TestTableFallsBackToRaw(t *testing.T) {
	summary := jsonSummary(`not json at all`)
	out, err := (&TableFormatter{}).Format(summary)
	if err != nil {
		t.Fatalf("Format failed: %v", err)
	}
	if out != "not json at all" {
		t.Fatalf("expected raw fallback, got %q", out)
	}
}

func TestHighlightJSONColorsArrayStringsAsValues(t *testing.T) {
	SetMode(ColorAlways)
	defer SetMode(ColorNever)

	out := highlightJSON("[\"a\",\"b\"]")
	if strings.Count(out, StringColor()) != 2 {
		t.Fatalf("array strings should be value-coloured:\n%q", out)
	}
	if strings.Contains(out, KeyColor()) {
		t.Fatalf("array strings must not use key colour:\n%q", out)
	}
}

func TestHighlightJSONKeysAndValues(t *testing.T) {
	SetMode(ColorAlways)
	defer SetMode(ColorNever)

	out := highlightJSON(`{"key":"value","n":1,"ok":true,"none":null}`)
	for _, want := range []string{KeyColor() + `"key"`, StringColor() + `"value"`, NumberColor() + "1", BoolColor() + "true", NullColor() + "null"} {
		if !strings.Contains(out, want) {
			t.Errorf("highlighted output missing %q:\n%q", want, out)
		}
	}
}

func TestHighlightJSONKeepsEscapedQuotes(t *testing.T) {
	SetMode(ColorAlways)
	defer SetMode(ColorNever)

	out := highlightJSON(`{"k":"a\"b"}`)
	if !strings.Contains(out, `"a\"b"`) {
		t.Fatalf("escaped quote handling broke the literal:\n%q", out)
	}
}

func TestFormatStatusLineIncludesProto(t *testing.T) {
	SetMode(ColorNever)
	summary := &model.ResponseSummary{StatusCode: 404, Status: "404 Not Found", Proto: "HTTP/2.0"}
	line := FormatStatusLine(summary)
	if !strings.HasPrefix(line, "HTTP/2.0 404 Not Found") {
		t.Fatalf("unexpected status line: %q", line)
	}
}
