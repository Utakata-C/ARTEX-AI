package model

import "time"

// RequestRecord is a serializable representation of a completed HTTP request for history storage.
type RequestRecord struct {
	ID        string            `json:"id"`
	Timestamp time.Time         `json:"timestamp"`
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      string            `json:"body,omitempty"`
	BodyTruncated bool          `json:"body_truncated,omitempty"`

	// Response summary
	ResponseStatus int    `json:"response_status"`
	ResponseBody   string `json:"response_body,omitempty"`
	ResponseTruncated bool `json:"response_truncated,omitempty"`

	// Timing
	DurationMs int64 `json:"duration_ms"`
}
