// Package api is a client for the part of the BlackBox API used by the tool.
package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	apiPath = "/api/v1"

	probeTimeout = 5 * time.Second
	dialTimeout  = 30 * time.Second
)

// Pauses before each retry of a failed connection.
var retryDelays = []time.Duration{0, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}

type Client struct {
	base  string // <server>/app
	token string
	http  *http.Client

	legacy bool // server 2.x, see Legacy
}

// Legacy reports whether the server is 2.x. It is known after the first call that returns data.
func (c *Client) Legacy() bool { return c.legacy }

// New checks that the server is reachable and returns a client for it.
func New(serverURL, token string, ignoreSSL bool) (*Client, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil, &URLError{Message: fmt.Sprintf("Check url provided %q", serverURL), Err: err}
	}
	if err := probe(serverURL, ignoreSSL); err != nil {
		return nil, err
	}
	return &Client{
		base:  u.ResolveReference(&url.URL{Path: "app"}).String(),
		token: token,
		http:  newHTTPClient(dialTimeout, 0, ignoreSSL),
	}, nil
}

func newHTTPClient(connect, response time.Duration, ignoreSSL bool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: connect}).DialContext,
			TLSHandshakeTimeout:   connect,
			ResponseHeaderTimeout: response,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: ignoreSSL}, //nolint:gosec // --ignore-ssl
			ForceAttemptHTTP2:     true,
			IdleConnTimeout:       90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func probe(serverURL string, ignoreSSL bool) error {
	client := newHTTPClient(probeTimeout, probeTimeout, ignoreSSL)
	defer client.CloseIdleConnections()
	resp, err := client.Get(serverURL)
	if err != nil {
		if isCertError(err) {
			return certError(serverURL, err)
		}
		return &URLError{Message: fmt.Sprintf("Failed connection to %q: %v", serverURL, cause(err)), Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return newHTTPError(resp, body)
	}
	return nil
}

func (c *Client) Groups() ([]Group, error) {
	return request[[]Group](c, http.MethodGet, "/groups", nil)
}

func (c *Client) Group(uuid string) (Group, error) {
	return request[Group](c, http.MethodGet, "/groups/"+esc(uuid), nil)
}

func (c *Client) Sites() ([]Site, error) {
	return request[[]Site](c, http.MethodGet, "/sites", nil)
}

func (c *Client) Site(uuid string) (Site, error) {
	return request[Site](c, http.MethodGet, "/sites/"+esc(uuid), nil)
}

func (c *Client) AddSite(targetURL, groupUUID string) (Site, error) {
	body := map[string]string{"url": targetURL, "groupUUID": groupUUID}
	return request[Site](c, http.MethodPost, "/sites/add", body)
}

func (c *Client) SiteSettings(siteUUID string) (SiteSettings, error) {
	return request[SiteSettings](c, http.MethodGet, "/sites/"+esc(siteUUID)+"/settings", nil)
}

func (c *Client) SetSiteSettings(siteUUID string, settings NewSiteSettings) error {
	_, err := c.call(http.MethodPost, "/sites/"+esc(siteUUID)+"/settings", settings)
	return err
}

func (c *Client) StartScan(siteUUID string) (Scan, error) {
	return request[Scan](c, http.MethodPost, "/sites/"+esc(siteUUID)+"/start", nil)
}

func (c *Client) StopScan(siteUUID string) error {
	_, err := c.call(http.MethodPost, "/sites/"+esc(siteUUID)+"/stop", nil)
	return err
}

// scanPath returns the path of a scan by its UUID or number, see Scan.ID.
func scanPath(siteUUID, scanID string) string {
	if IsScanNumber(scanID) {
		return "/sites/" + esc(siteUUID) + "/scans/" + scanID
	}
	return "/scans/" + esc(scanID)
}

func (c *Client) Scan(siteUUID, scanID string) (Scan, error) {
	scan, err := request[Scan](c, http.MethodGet, scanPath(siteUUID, scanID), nil)
	var httpErr *HTTPError
	if errors.As(err, &httpErr) && httpErr.Status == http.StatusNotFound {
		err = errors.New("the specified scan was not found")
	}
	return scan, err
}

// CreateSharedLink returns the UUID of a new link to the scan.
func (c *Client) CreateSharedLink(siteUUID, scanID string) (string, error) {
	var body any
	if !c.legacy {
		body = struct{}{}
	}
	link, err := request[Ref](c, http.MethodPost, scanPath(siteUUID, scanID)+"/shared", body)
	return link.UUID, err
}

func (c *Client) VulnGroups(siteUUID, scanID string) ([]VulnGroup, error) {
	return request[[]VulnGroup](c, http.MethodGet, scanPath(siteUUID, scanID)+"/vulnerabilities", nil)
}

// VulnPage returns one page of a vulnerability group; pages start with 1.
func (c *Client) VulnPage(
	siteUUID, scanID, issueType, requestKey, severity string, page, limit int,
) (VulnPage, error) {
	query := url.Values{"page": {strconv.Itoa(page)}, "limit": {strconv.Itoa(limit)}}
	path := fmt.Sprintf("%s/vulnerabilities/%s/%s/%s?%s",
		scanPath(siteUUID, scanID), esc(issueType), esc(requestKey), esc(severity), query.Encode())
	return request[VulnPage](c, http.MethodGet, path, nil)
}

// CreateAuthProfile returns the UUID of the new profile.
func (c *Client) CreateAuthProfile(body any) (string, error) {
	path := "/auth-profiles"
	if c.legacy {
		path = "/authprofiles"
	}
	profile, err := request[Ref](c, http.MethodPost, path, body)
	return profile.UUID, err
}

func (c *Client) HTMLReport(siteUUID, scanID, locale, template string) ([]byte, error) {
	return c.report("html", siteUUID, scanID, url.Values{"locale": {locale}, "template": {template}})
}

func (c *Client) SARIFReport(siteUUID, scanID, locale string) ([]byte, error) {
	return c.report("sarif", siteUUID, scanID, url.Values{"locale": {locale}})
}

func (c *Client) report(format, siteUUID, scanID string, query url.Values) ([]byte, error) {
	path := apiPath + "/reports/"
	if c.legacy {
		path = "/reports/v1/"
	}
	path += format + "/"
	if IsScanNumber(scanID) {
		path += esc(siteUUID) + "/"
	}
	return c.do(http.MethodGet, path+esc(scanID)+"?"+query.Encode(), nil)
}

// request sends body as JSON unless it is nil and decodes the answer.
func request[T any](c *Client, method, path string, body any) (T, error) {
	var out T
	data, err := c.call(method, path, body)
	if err != nil {
		return out, err
	}
	if data, err = c.unwrap(data); err != nil {
		return out, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("unexpected response to %s %s: %w", method, path, err)
	}
	return out, nil
}

// unwrap returns the payload of {"ok": true, "data": ...}, the format of servers 2.x.
// Newer servers send the payload itself.
func (c *Client) unwrap(data []byte) ([]byte, error) {
	var envelope struct {
		OK    *bool           `json:"ok"`
		Data  json.RawMessage `json:"data"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(data, &envelope) != nil || envelope.OK == nil {
		return data, nil
	}
	c.legacy = true
	if !*envelope.OK {
		return nil, fmt.Errorf("the server returned an error: %s", envelope.Error)
	}
	return envelope.Data, nil
}

// call sends body as JSON unless it is nil and returns the raw answer.
func (c *Client) call(method, path string, body any) ([]byte, error) {
	if body == nil {
		return c.do(method, apiPath+path, nil)
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return c.do(method, apiPath+path, data)
}

func (c *Client) do(method, path string, body []byte) ([]byte, error) {
	resp, err := c.send(method, path, body)
	if err != nil {
		switch {
		case isCertError(err):
			return nil, certError(c.base, err)
		case isDialError(err):
			return nil, &URLError{Message: cause(err).Error(), Err: err}
		}
		return nil, fmt.Errorf("error while handling request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("error while reading response to %s %s: %w", method, path, err)
	}
	slog.Debug(fmt.Sprintf("%s %s: %s", method, path, resp.Status))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, newHTTPError(resp, data)
	}
	return data, nil
}

func (c *Client) send(method, path string, body []byte) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequest(method, c.base+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Basic "+c.token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err == nil || !isDialError(err) || attempt == len(retryDelays) {
			return resp, err
		}
		slog.Warn(fmt.Sprintf("connection failed, retrying: %v", cause(err)))
		time.Sleep(retryDelays[attempt])
	}
}

func newHTTPError(resp *http.Response, body []byte) *HTTPError {
	e := &HTTPError{Status: resp.StatusCode}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType == "application/json" && json.Valid(body) {
		e.JSON = body
	}
	return e
}

func certError(serverURL string, err error) *URLError {
	return &URLError{
		Message: fmt.Sprintf("SSL verification failed for %q, it is possible to ignore SSL verification "+
			"if you trust this server: %v", serverURL, cause(err)),
		Err: err,
	}
}

func isCertError(err error) bool {
	var certErr *tls.CertificateVerificationError
	return errors.As(err, &certErr)
}

// isDialError reports whether no connection was made, so nothing was sent.
func isDialError(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && (opErr.Op == "dial" || opErr.Op == "proxyconnect")
}

// cause drops the method and URL that net/http adds to its errors.
func cause(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// esc escapes one path segment, including "/".
func esc(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}
