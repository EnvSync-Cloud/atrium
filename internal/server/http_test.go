package server

import (
	"net/http"
	"testing"
	"time"
)

func TestTuneHTTP(t *testing.T) {
	TuneHTTP(nil)
	srv := &http.Server{}
	TuneHTTP(srv)
	if srv.ReadHeaderTimeout != 10*time.Second || srv.ReadTimeout != 30*time.Second || srv.WriteTimeout != 30*time.Second || srv.IdleTimeout != 120*time.Second {
		t.Fatalf("timeouts header=%s read=%s write=%s idle=%s", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes != 1<<20 {
		t.Fatalf("max header bytes %d", srv.MaxHeaderBytes)
	}
}
