package main

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adamcsk1/stormwarden/internal/app"
)

func TestHealthcheckUsesConfiguredBindAddress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	if err := healthcheck(strings.TrimPrefix(server.URL, "http://")); err != nil {
		t.Fatal(err)
	}
}

func TestOccupiedPortPreservesActiveSession(t *testing.T) {
	dir := t.TempDir()
	cfg := app.Config{
		Password:  "current-password",
		DataPath:  filepath.Join(dir, "test.db"),
		ExportDir: filepath.Join(dir, "exports"),
		Timezone:  time.UTC,
	}
	active, err := app.New(cfg, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	server := httptest.NewServer(active.Handler())
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Post(server.URL+"/login", "application/x-www-form-urlencoded", strings.NewReader("password=current-password"))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	cookies := response.Cookies()
	if response.StatusCode != http.StatusSeeOther || len(cookies) != 2 {
		t.Fatal("expected a signed-in device")
	}
	cfg.ListenAddr = server.Listener.Addr().String()
	cfg.Password = "replacement-password"
	var bindErr *net.OpError
	if err := runServer(cfg, slog.Default()); !errors.As(err, &bindErr) || bindErr.Op != "listen" {
		t.Fatalf("expected listener failure, got %v", err)
	}
	for _, cookie := range cookies {
		req, err := http.NewRequest(http.MethodGet, server.URL+"/login", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(cookie)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
			t.Fatalf("failed startup invalidated %s", cookie.Name)
		}
	}
}
