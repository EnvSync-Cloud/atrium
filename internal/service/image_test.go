package service

import "testing"

func TestDetectSafeImage(t *testing.T) {
	png := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0}
	if ctype, ok := DetectSafeImage(png); !ok || ctype != "image/png" {
		t.Fatalf("png %q %v", ctype, ok)
	}
	jpeg := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0, 0, 0, 0, 0, 0}
	if ctype, ok := DetectSafeImage(jpeg); !ok || ctype != "image/jpeg" {
		t.Fatalf("jpeg %q %v", ctype, ok)
	}
	webp := []byte("RIFF....WEBP")
	if ctype, ok := DetectSafeImage(webp); !ok || ctype != "image/webp" {
		t.Fatalf("webp %q %v", ctype, ok)
	}
	if _, ok := DetectSafeImage([]byte("<svg xmlns='http://www.w3.org/2000/svg'></svg>")); ok {
		t.Fatal("svg accepted")
	}
	if _, ok := DetectSafeImage([]byte("<html><script>alert(1)</script></html>")); ok {
		t.Fatal("html accepted")
	}
	if _, ok := DetectSafeImage([]byte("GIF89a......")); ok {
		t.Fatal("gif accepted")
	}
}
