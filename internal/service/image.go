package service

import (
	"bytes"

	"github.com/bravo68web/atrium/internal/telemetry"
)

const (
	MaxCIMDBytes = 64 << 10
	MaxLogoBytes = 256 << 10
)

// DetectSafeImage reports PNG, JPEG, or WebP from magic bytes.
// SVG, HTML, and other payloads are rejected.
func DetectSafeImage(data []byte) (string, bool) {
	defer telemetry.Step("service.DetectSafeImage")()
	if len(data) < 12 {
		return "", false
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		return "", false
	}
	if bytes.HasPrefix(data, []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}) {
		return "image/png", true
	}
	if bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF}) {
		return "image/jpeg", true
	}
	if bytes.HasPrefix(data, []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		return "image/webp", true
	}
	return "", false
}
