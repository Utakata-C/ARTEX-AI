package agent

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPRequestSaveBodySuppressesInline(t *testing.T) {
	body := bytes.Repeat([]byte("A"), 100<<10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "work")
	ts.SetHTTPWorkDir(t.TempDir())
	out := callHTTPTool(t, ts, map[string]any{"url": srv.URL, "save_body": true})
	var res struct {
		Body      string `json:"body"`
		SavedTo   string `json:"saved_to"`
		BodyBytes int    `json:"body_bytes"`
		PageClass string `json:"page_class"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if res.Body != "" {
		t.Fatalf("save_body 默认不应内联正文，got %d bytes", len(res.Body))
	}
	if res.SavedTo == "" || res.BodyBytes != len(body) {
		t.Fatalf("saved_to/body_bytes 错误: %+v", res)
	}
	if res.PageClass == "" {
		t.Fatalf("page_class 缺失: %s", out)
	}
}

func TestHTTPRequestBodyRegex(t *testing.T) {
	body := []byte("<html><body>APP_KEY=abc123&amp;x</body></html>")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "work")
	ts.SetHTTPWorkDir(t.TempDir())
	out := callHTTPTool(t, ts, map[string]any{
		"url": srv.URL, "body_regex": `APP_KEY=[A-Za-z0-9]+`,
	})
	var res struct {
		Body       string `json:"body"`
		MatchCount int    `json:"match_count"`
		Matches    []struct {
			Snippet string `json:"snippet"`
		} `json:"body_matches"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if res.Body != "" || res.MatchCount != 1 || len(res.Matches) != 1 {
		t.Fatalf("body_regex 应只回命中片段: %+v", res)
	}
	if res.Matches[0].Snippet == "" {
		t.Fatalf("命中片段为空: %s", out)
	}
}

func TestClassifyHTTPPage(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   string
	}{
		{302, "", "redirect"},
		{200, "<title>Just a moment</title>", "challenge"},
		{200, "SQLSTATE[HY000]", "debug"},
		{200, "normal page", "normal"},
	}
	for _, tc := range cases {
		if got := classifyHTTPPage(tc.status, http.Header{}, []byte(tc.body)); got != tc.want {
			t.Fatalf("classifyHTTPPage(%d,%q)=%s, want %s", tc.status, tc.body, got, tc.want)
		}
	}
}
