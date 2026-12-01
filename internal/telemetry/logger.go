package telemetry

import (
	"log/slog"
	"os"
	"strings"
)

// ConfigureLogger initializes the default slog logger (and bridges stdlib log)
// with either "json" or "text" formatting.
func ConfigureLogger(format string) *slog.Logger {
	var handler slog.Handler
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		handler = slog.NewTextHandler(os.Stdout, opts)
	}
	logger := slog.New(handler)
	slog.SetDefault(logger)
	return logger
}
