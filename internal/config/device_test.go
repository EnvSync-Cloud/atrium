package config

import (
	"strings"
	"testing"
)

func TestDeviceVerificationURIDefaultsAndEncoding(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.Issuer = "https://idp.example"
	if got := cfg.DeviceVerificationURI(); got != "https://idp.example/device" {
		t.Fatalf("default uri %s", got)
	}
	cfg.Security.Issuer = "https://idp.example/"
	if got := cfg.DeviceVerificationURI(); got != "https://idp.example/device" {
		t.Fatalf("trimmed issuer uri %s", got)
	}
	cfg.Device.VerificationURI = "https://envsync.cloud/auth?mode=device"
	if got := cfg.DeviceVerificationURI(); got != "https://envsync.cloud/auth?mode=device" {
		t.Fatalf("custom uri %s", got)
	}
	complete := VerificationURIComplete(cfg.DeviceVerificationURI(), "AB CD&X")
	if complete != "https://envsync.cloud/auth?mode=device&user_code=AB+CD%26X" && complete != "https://envsync.cloud/auth?mode=device&user_code=AB%20CD%26X" {
		t.Fatalf("encoded complete %s", complete)
	}
	if !strings.Contains(complete, "mode=device") || strings.Contains(complete, " ") {
		t.Fatalf("query not preserved %s", complete)
	}
	plain := VerificationURIComplete("https://idp.example/device", "WDJB-MJHT")
	if plain != "https://idp.example/device?user_code=WDJB-MJHT" {
		t.Fatalf("plain complete %s", plain)
	}
}

func TestDeviceVerificationURIValidation(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
		want    string
	}{
		{name: "empty", yaml: "device: {}\n", want: "http://localhost:8080/device"},
		{name: "hosted", yaml: "device:\n  verification_uri: https://envsync.cloud/auth?mode=device\n", want: "https://envsync.cloud/auth?mode=device"},
		{name: "local http", yaml: "device:\n  verification_uri: http://127.0.0.1:3000/auth?mode=device\n", want: "http://127.0.0.1:3000/auth?mode=device"},
		{name: "localhost", yaml: "device:\n  verification_uri: http://localhost:3000/auth\n", want: "http://localhost:3000/auth"},
		{name: "ipv6 loopback", yaml: "device:\n  verification_uri: http://[::1]:3000/auth\n", want: "http://[::1]:3000/auth"},
		{name: "public http", yaml: "device:\n  verification_uri: http://envsync.cloud/auth\n", wantErr: "local development"},
		{name: "credentials", yaml: "device:\n  verification_uri: https://user:pass@envsync.cloud/auth\n", wantErr: "credentials"},
		{name: "fragment", yaml: "device:\n  verification_uri: https://envsync.cloud/auth#code\n", wantErr: "fragment"},
		{name: "javascript", yaml: "device:\n  verification_uri: javascript:alert(1)\n", wantErr: "not allowed"},
		{name: "data", yaml: "device:\n  verification_uri: data:text/html,hi\n", wantErr: "not allowed"},
		{name: "relative", yaml: "device:\n  verification_uri: /device\n", wantErr: "absolute https"},
		{name: "loop", yaml: "security:\n  issuer: https://idp.example\ndevice:\n  verification_uri: https://idp.example/device?mode=device\n", wantErr: "must not redirect"},
		{name: "other host device path", yaml: "security:\n  issuer: https://idp.example\ndevice:\n  verification_uri: https://envsync.cloud/device\n", want: "https://envsync.cloud/device"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.yaml))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.DeviceVerificationURI(); got != tc.want {
				t.Fatalf("uri %s", got)
			}
		})
	}
}
