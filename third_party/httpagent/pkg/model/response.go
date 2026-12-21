package model

import (
	"net/http"
	"time"
)

// ResponseSummary holds the aggregated response data after an HTTP request completes.
type ResponseSummary struct {
	StatusCode int
	Status     string
	Proto      string
	Headers    http.Header
	Body       []byte
	TLSInfo    *TLSInfo

	// Timing breakdown
	Timing TimingStats

	// Request info for display
	RequestMethod string
	RequestURL    string
}

// TLSInfo holds TLS connection details.
type TLSInfo struct {
	Version     string
	CipherSuite string
	ServerName  string
}

// TimingStats holds detailed timing breakdown of an HTTP request.
type TimingStats struct {
	DNSLookup      time.Duration
	TCPConnection  time.Duration
	TLSHandshake   time.Duration
	ServerProcessing time.Duration
	TimeToFirstByte time.Duration
	Total          time.Duration

	// Timestamps
	StartTime time.Time
	EndTime   time.Time
}
