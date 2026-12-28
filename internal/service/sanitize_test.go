package service

import "testing"

func TestSanitizeDisplayTextStripsControlAndBidi(t *testing.T) {
	raw := "Evil\u202eapp\x00<script>\u2066name"
	got := SanitizeDisplayText(raw)
	if got != "Evilapp<script>name" {
		t.Fatalf("got %q", got)
	}
}

func TestSanitizeDisplayTextCapsName(t *testing.T) {
	long := stringsRepeat("a", 140)
	got := SanitizeDisplayText(long)
	if n := len([]rune(got)); n != 100 {
		t.Fatalf("len=%d value=%q", n, got)
	}
}

func TestClientInitials(t *testing.T) {
	if got := ClientInitials("Field Notes"); got != "FN" {
		t.Fatalf("got %q", got)
	}
	if got := ClientInitials("\u202ealpha"); got != "A" {
		t.Fatalf("got %q", got)
	}
	if got := ClientInitials(""); got != "?" {
		t.Fatalf("got %q", got)
	}
}

func TestSafeHTTPSLink(t *testing.T) {
	if SafeHTTPSLink("https://app.example/path") == "" {
		t.Fatal("https rejected")
	}
	if SafeHTTPSLink("http://app.example") != "" {
		t.Fatal("http accepted")
	}
	if SafeHTTPSLink("javascript:alert(1)") != "" {
		t.Fatal("javascript accepted")
	}
	if SafeHTTPSLink("https://user:pass@app.example/") != "" {
		t.Fatal("userinfo accepted")
	}
	if SafeHTTPSLink("data:image/png;base64,aaaa") != "" {
		t.Fatal("data accepted")
	}
}

func TestIsLocalRedirect(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:8787/cb",
		"http://localhost/cb",
		"http://[::1]/cb",
		"http://127.0.0.8/cb",
	} {
		if !IsLocalRedirect(raw) {
			t.Fatalf("expected local %s", raw)
		}
	}
	if IsLocalRedirect("https://app.example/cb") {
		t.Fatal("public marked local")
	}
}

func stringsRepeat(s string, n int) string {
	b := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		b = append(b, s...)
	}
	return string(b)
}
