package api

import (
	"encoding/json"
	"fmt"
)

// HTTPError is a non-2xx answer of the server.
type HTTPError struct {
	Status int
	JSON   json.RawMessage // response body, nil if it is not JSON
}

func (e *HTTPError) Error() string { return fmt.Sprintf("HTTP %d", e.Status) }

// URLError means that the server URL is wrong or the server is unreachable.
type URLError struct {
	Message string
	Err     error
}

func (e *URLError) Error() string { return e.Message }
func (e *URLError) Unwrap() error { return e.Err }
