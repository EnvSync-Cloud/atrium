package service

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSignCountRejected(t *testing.T) {
	if signCountRejected(0, 0) {
		t.Fatal("zero to zero is allowed")
	}
	if signCountRejected(0, 1) {
		t.Fatal("increase from zero is allowed")
	}
	if !signCountRejected(2, 2) {
		t.Fatal("equal non-zero must reject")
	}
	if !signCountRejected(5, 3) {
		t.Fatal("decrease must reject")
	}
	if signCountRejected(3, 8) {
		t.Fatal("increase is allowed")
	}
}

func TestClipPasskeyName(t *testing.T) {
	if got := clipPasskeyName("  "); got != "Passkey" {
		t.Fatalf("empty %q", got)
	}
	if got := clipPasskeyName(strings.Repeat("b", 64)); got != strings.Repeat("b", 64) {
		t.Fatalf("64 ascii %q", got)
	}
	got := clipPasskeyName(strings.Repeat("a", 63) + "é")
	if !utf8.ValidString(got) {
		t.Fatalf("invalid utf-8 %q", got)
	}
	if got != strings.Repeat("a", 63) {
		t.Fatalf("truncated %q", got)
	}
}
