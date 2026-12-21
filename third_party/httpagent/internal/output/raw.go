package output

import (
	"httpagent/pkg/model"
)

// RawFormatter outputs the response body as-is.
type RawFormatter struct{}

func (r *RawFormatter) Name() string { return "raw" }

func (r *RawFormatter) Format(resp *model.ResponseSummary) (string, error) {
	if resp == nil {
		return "", nil
	}
	return string(resp.Body), nil
}
