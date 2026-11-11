package service

import (
	"strings"
	"testing"
)

func TestParseImportCSV(t *testing.T) {
	// A spreadsheet's byte-order mark and header case don't matter; a
	// broken line is reported, not fatal.
	rows, errs, err := ParseImportCSV(strings.NewReader("\ufeffEMAIL , Display_Name\nama@example.com,Ama\n\"kofi@example.com,Kofi\nyaw@example.com,Yaw\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || rows[0].Email != "ama@example.com" || *rows[0].DisplayName != "Ama" {
		t.Fatalf("rows: %+v", rows)
	}
	if len(errs) != 1 || errs[0].Index != 1 || !strings.Contains(errs[0].Message, "isn't valid CSV") {
		t.Fatalf("errs: %+v", errs)
	}
	if _, _, err := ParseImportCSV(strings.NewReader("email\n" + strings.Repeat("a@example.com\n", MaxImportRows+1))); err == nil {
		t.Fatal("too many rows accepted")
	}
}
