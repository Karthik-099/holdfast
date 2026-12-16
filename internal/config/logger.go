package config

import (
	"io"
	"log/slog"
	"strings"
)

// Logger builds the process logger from log.level and log.format.
func (l Log) Logger(w io.Writer) *slog.Logger {
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(strings.ToUpper(l.Level))) // Validate already rejected unknown levels; Info is the zero value
	opts := &slog.HandlerOptions{Level: lv}
	if l.Format == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
