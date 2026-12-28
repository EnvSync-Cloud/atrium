package service

import "testing"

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
