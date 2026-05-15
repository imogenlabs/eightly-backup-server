package node

import "testing"

func TestFormatSize(t *testing.T) {
	tests := []struct {
		bytes    uint64
		expected string
	}{
		{0, "0 B"},
		{1, "1.00 B"},
		{100, "100.00 B"},
		{1023, "1023.00 B"},
		{1024, "1.00 KB"},
		{1024 * 1024, "1.00 MB"},
		{1024 * 1024 * 1024, "1.00 GB"},
		{1024 * 1024 * 1024 * 1024, "1.00 TB"},
		{1536, "1.50 KB"},
		{500 * 1024 * 1024, "500.00 MB"},
		{2 * 1024 * 1024 * 1024 * 1024, "2.00 TB"},
		{10 * 1024 * 1024 * 1024 * 1024, "10.00 TB"},
		// Edge: beyond TB stays at TB
		{100 * 1024 * 1024 * 1024 * 1024, "100.00 TB"},
	}

	for _, tt := range tests {
		got := formatSize(tt.bytes)
		if got != tt.expected {
			t.Errorf("formatSize(%d) = %q, want %q", tt.bytes, got, tt.expected)
		}
	}
}

func TestFormatSize_Boundary(t *testing.T) {
	// Just under 1 KB
	got := formatSize(1023)
	if got != "1023.00 B" {
		t.Errorf("expected 1023.00 B, got %s", got)
	}
	// Exactly 1 KB
	got = formatSize(1024)
	if got != "1.00 KB" {
		t.Errorf("expected 1.00 KB, got %s", got)
	}
}

func TestFormatSize_SmallValues(t *testing.T) {
	got := formatSize(42)
	if got != "42.00 B" {
		t.Errorf("expected 42.00 B, got %s", got)
	}
}
