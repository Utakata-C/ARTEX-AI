package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/jaykwok/artex/traffic"
)

func TestHTTPToolRecordingProxyURL(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Host != "capture-check.invalid" {
			t.Errorf("unexpected target host %q", r.URL.Host)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"proxied\":true}"))
	}))
	defer upstream.Close()
	recorder, err := traffic.Open(t.TempDir(), upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	s := &Server{m: &Manager{traffic: recorder, trafficOn: true}}
	raw, _ := json.Marshal(map[string]any{
		"url":                 "http://capture-check.invalid/probe",
		"timeout_ms":          3000,
		"use_recording_proxy": true,
	})
	out, failed := s.runHTTPTool(context.Background(), raw, nil)
	if failed {
		t.Fatalf("recording proxy request failed: %s", out)
	}
	var reply struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal([]byte(out), &reply); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || reply.Status != http.StatusOK || reply.Body != "{\"proxied\":true}" {
		t.Fatalf("unexpected proxy result: calls=%d status=%d body=%s", calls.Load(), reply.Status, reply.Body)
	}
}
