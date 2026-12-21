package client

import (
	"crypto/tls"
	"net/http"
	"net/http/httptrace"
	"time"

	"httpagent/pkg/model"
)

// NewClient builds an *http.Client from the given options.
func NewClient(opts model.Options) (*http.Client, error) {
	transport, err := NewTransport(opts)
	if err != nil {
		return nil, err
	}

	client := &http.Client{
		Transport:     transport,
		CheckRedirect: NewRedirectPolicy(opts),
		Timeout:       opts.Timeout,
	}

	return client, nil
}

// NewClientWithTrace builds an *http.Client with httptrace hooks for detailed timing.
func NewClientWithTrace(opts model.Options, timing *model.TimingStats) (*http.Client, error) {
	transport, err := NewTransport(opts)
	if err != nil {
		return nil, err
	}

	client := &http.Client{
		Transport: &timingTransport{
			transport: transport,
			timing:    timing,
		},
		CheckRedirect: NewRedirectPolicy(opts),
		Timeout:       opts.Timeout,
	}

	return client, nil
}

// timingTransport wraps an http.RoundTripper to collect timing stats.
type timingTransport struct {
	transport http.RoundTripper
	timing    *model.TimingStats
}

func (t *timingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.timing == nil {
		return t.transport.RoundTrip(req)
	}

	// RoundTripper implementations may be called concurrently; the trace
	// callbacks below write these variables from the same goroutine that
	// performs the round trip, so they stay local to this invocation.
	start := time.Now()

	var dnsStart, dnsEnd time.Time
	var tlsStart, tlsEnd time.Time
	var connectStart, connectEnd time.Time
	var gotFirstByte time.Time

	trace := &httptrace.ClientTrace{
		DNSStart: func(info httptrace.DNSStartInfo) {
			dnsStart = time.Now()
		},
		DNSDone: func(info httptrace.DNSDoneInfo) {
			dnsEnd = time.Now()
		},
		TLSHandshakeStart: func() {
			tlsStart = time.Now()
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			tlsEnd = time.Now()
		},
		ConnectStart: func(network, addr string) {
			connectStart = time.Now()
		},
		ConnectDone: func(network, addr string, err error) {
			connectEnd = time.Now()
		},
		GotFirstResponseByte: func() {
			gotFirstByte = time.Now()
		},
	}

	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

	resp, err := t.transport.RoundTrip(req)
	end := time.Now()

	t.timing.StartTime = start
	t.timing.EndTime = end
	t.timing.Total = end.Sub(start)

	if err == nil {
		if !dnsStart.IsZero() && !dnsEnd.IsZero() {
			t.timing.DNSLookup = dnsEnd.Sub(dnsStart)
		}
		if !connectStart.IsZero() && !connectEnd.IsZero() {
			t.timing.TCPConnection = connectEnd.Sub(connectStart)
		}
		if !tlsStart.IsZero() && !tlsEnd.IsZero() {
			t.timing.TLSHandshake = tlsEnd.Sub(tlsStart)
		}
		if !gotFirstByte.IsZero() {
			t.timing.TimeToFirstByte = gotFirstByte.Sub(start)
			t.timing.ServerProcessing = end.Sub(gotFirstByte)
		}
	}

	return resp, err
}
