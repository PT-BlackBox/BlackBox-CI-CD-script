package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
)

// logHandler writes "<date> <time>,<ms> LEVEL [root] message" lines. Attributes are not used.
type logHandler struct {
	mu  sync.Mutex
	out io.Writer
}

func (h *logHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *logHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *logHandler) WithGroup(string) slog.Handler            { return h }

func (h *logHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	level := strings.Replace(r.Level.String(), "WARN", "WARNING", 1)
	_, err := fmt.Fprintf(h.out, "%s %s [root] %s\n", r.Time.Format("2006-01-02 15:04:05,000"), level, r.Message)
	return err
}
