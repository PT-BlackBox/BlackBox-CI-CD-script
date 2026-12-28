package scan

import (
	"fmt"
	"regexp"
	"strings"
)

// (scheme://)hostname(:port)(/path)(?query)(#fragment)
var urlPattern = regexp.MustCompile(`^(?:(?i:(https?))://)?` +
	`([^\s@.:/?&#]+(?:\.[^\s@.:/?&#]+)*)` +
	`(?::(\d{1,5}))?` +
	`((?:/[^\s/?#]*)+)?` +
	`(?:\?([^\s#]*))?` +
	`(?:#(\S*))?$`)

// normalizeURL brings a target URL to the form in which the server stores site URLs.
func normalizeURL(raw string) (string, error) {
	m := urlPattern.FindStringSubmatch(raw)
	if m == nil {
		return "", fmt.Errorf("could not parse URL: %s", raw)
	}
	scheme, host, port, path, query, fragment := strings.ToLower(m[1]), m[2], strings.TrimLeft(m[3], "0"), m[4], m[5], m[6]
	if m[3] != "" && port == "" {
		port = "0"
	}

	if scheme == "" {
		switch port {
		case "", "443":
			scheme = "https"
		case "80":
			scheme = "http"
		default:
			return "", fmt.Errorf("could not guess scheme for URL: %s", raw)
		}
	}

	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}

	out := scheme + "://" + strings.ToLower(host)
	if port != "" {
		out += ":" + port
	}
	if path == "" {
		path = "/"
	}
	out += path
	if query != "" {
		out += "?" + query
	}
	if fragment != "" {
		out += "#" + fragment
	}
	return out, nil
}
