package app

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runChromeTest(t *testing.T, url string) {
	t.Helper()
	chrome := os.Getenv("CHROME_BIN")
	if chrome == "" {
		t.Skip("CHROME_BIN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions", "--user-data-dir="+filepath.Join(t.TempDir(), "chrome"), "--virtual-time-budget=15000", "--dump-dom", url)
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), `id="browser-result">PASS</p>`) {
		text := string(output)
		if len(text) > 3000 {
			text = text[len(text)-3000:]
		}
		t.Fatalf("browser regression failed: %v\n%s", err, text)
	}
}
