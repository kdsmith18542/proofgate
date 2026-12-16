package ingest

import (
	"errors"
	"strings"
	"testing"
)

func TestDeeplyNestedJSONIsRejected(t *testing.T) {
	deep := strings.Repeat("[", 200) + strings.Repeat("]", 200)
	report := `{"report_version":1,"claim":{"summary":"x","source":"manual"},"subject":{"repo":"example.invalid/r","base_commit":"abcdef0"},"recipe":{"type":"shell","command":["sh"],"nesting":` + deep + `}}`
	if _, err := parseReport([]byte(report)); err == nil {
		t.Fatal("deeply nested JSON report was accepted")
	} else if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("error = %v, want ErrIncomplete", err)
	} else if !strings.Contains(err.Error(), "nesting") {
		t.Fatalf("error = %v, want a nesting-depth explanation", err)
	}
}
