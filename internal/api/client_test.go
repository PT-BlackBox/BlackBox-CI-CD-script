package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseUUID(t *testing.T) {
	const want = "ccb7de77-ff51-464d-bf25-7ebcfe0403d6"
	for _, in := range []string{want, strings.ToUpper(want), "{" + want + "}", strings.ReplaceAll(want, "-", "")} {
		if got, err := ParseUUID(in); got != want || err != nil {
			t.Errorf("ParseUUID(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "RESET", want + "0", "../" + want} {
		if _, err := ParseUUID(in); err == nil {
			t.Errorf("ParseUUID(%q): no error", in)
		}
	}
}

func TestTLSVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	srv.Config.ErrorLog = nil

	_, err := New(srv.URL, "t", false)
	var urlErr *URLError
	if !errors.As(err, &urlErr) || !strings.Contains(err.Error(), "SSL verification failed") {
		t.Errorf("self-signed certificate accepted: %v", err)
	}
	if _, err := New(srv.URL, "t", true); err != nil {
		t.Errorf("ignoreSSL: %v", err)
	}
}

func TestConnectionFailureIsRetried(t *testing.T) {
	defer func(d []time.Duration) { retryDelays = d }(retryDelays)
	retryDelays = []time.Duration{0, 100 * time.Millisecond}

	srv := httptest.NewServer(http.NotFoundHandler())
	c := &Client{base: srv.URL, http: newHTTPClient(time.Second, 0, false)}
	srv.Close()

	start := time.Now()
	_, err := c.Sites()
	var urlErr *URLError
	if !errors.As(err, &urlErr) {
		t.Errorf("got %v, want URLError", err)
	}
	if time.Since(start) < 100*time.Millisecond {
		t.Error("connection was not retried")
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer srv.Close()
	c := &Client{base: srv.URL, http: newHTTPClient(time.Second, 0, false)}
	var httpErr *HTTPError
	if _, err := c.Sites(); !errors.As(err, &httpErr) || httpErr.Status != 302 || calls != 1 {
		t.Errorf("got %v after %d calls", err, calls)
	}
}
