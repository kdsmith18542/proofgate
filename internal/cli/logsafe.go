package cli

import (
	"fmt"
	"io"
	"strings"
	"unicode"
)

// logWriter makes diagnostics safe to show in a CI log. Error messages can quote
// report text, and GitHub Actions reads workflow commands from the log: "::" at
// the start of a line, or "##[" anywhere in it. logWriter breaks both forms,
// treats a carriage return as a line break and shows other control characters
// as escapes. It writes complete lines; Flush writes what is left.
type logWriter struct {
	w       io.Writer
	pending strings.Builder
}

func (l *logWriter) Write(p []byte) (int, error) {
	l.pending.Write(p)
	text := l.pending.String()
	end := strings.LastIndexByte(text, '\n') + 1
	if end == 0 {
		return len(p), nil
	}
	l.pending.Reset()
	l.pending.WriteString(text[end:])
	if _, err := io.WriteString(l.w, inertLog(text[:end])); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush writes a final line that does not end in a line break.
func (l *logWriter) Flush() error {
	text := l.pending.String()
	l.pending.Reset()
	if text == "" {
		return nil
	}
	_, err := io.WriteString(l.w, inertLog(text))
	return err
}

func inertLog(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		var sb strings.Builder
		for _, r := range line {
			if unicode.IsControl(r) && r != '\t' {
				fmt.Fprintf(&sb, `\x%02x`, r)
			} else {
				sb.WriteRune(r)
			}
		}
		line = strings.ReplaceAll(sb.String(), "##[", "# #[")
		// Leading whitespace does not stop GitHub from reading a command.
		start := strings.TrimLeftFunc(line, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)
		})
		if strings.HasPrefix(start, "::") {
			line = "| " + line
		}
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}
