package api

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// ParseUUID returns the canonical form of s: lowercase with hyphens.
func ParseUUID(s string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(s))
	h = strings.TrimPrefix(h, "urn:uuid:")
	h = strings.ReplaceAll(strings.Trim(h, "{}"), "-", "")
	if _, err := hex.DecodeString(h); err != nil || len(h) != 32 {
		return "", fmt.Errorf("invalid UUID %q", s)
	}
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}
