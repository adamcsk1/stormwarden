package app

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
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

// Service workers run on real time, outside headless Chrome's virtual-time budget.
func runChromeWorkerTest(t *testing.T, url string) {
	t.Helper()
	chrome := os.Getenv("CHROME_BIN")
	if chrome == "" {
		t.Skip("CHROME_BIN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions", "--remote-debugging-port=0", "--remote-allow-origins=http://localhost", "--user-data-dir="+filepath.Join(t.TempDir(), "chrome"), "about:blank")
	stderr, err := command.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	endpoint := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			if line := strings.TrimSpace(scanner.Text()); strings.HasPrefix(line, "DevTools listening on ") {
				select {
				case endpoint <- strings.TrimPrefix(line, "DevTools listening on "):
				default:
				}
			}
		}
	}()
	var address string
	select {
	case address = <-endpoint:
	case <-ctx.Done():
		t.Fatal("Chrome debugging endpoint unavailable")
	}
	config, err := websocket.NewConfig(address, "http://localhost")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := config.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	id := 0
	call := func(method string, params any, session string) (json.RawMessage, error) {
		id++
		if err := websocket.JSON.Send(conn, map[string]any{"id": id, "method": method, "params": params, "sessionId": session}); err != nil {
			return nil, err
		}
		for {
			var reply struct {
				ID     int
				Result json.RawMessage
				Error  *struct{ Message string }
			}
			if err := websocket.JSON.Receive(conn, &reply); err != nil {
				return nil, err
			}
			if reply.ID != id {
				continue
			}
			if reply.Error != nil {
				return nil, fmt.Errorf("%s", reply.Error.Message)
			}
			return reply.Result, nil
		}
	}
	// Let Chrome stop its child processes before TempDir removes the profile.
	defer func() {
		_, _ = call("Browser.close", map[string]any{}, "")
		if err := command.Wait(); err != nil {
			t.Errorf("Chrome shutdown failed: %v", err)
		}
	}()
	created, err := call("Target.createTarget", map[string]any{"url": url}, "")
	if err != nil {
		t.Fatal(err)
	}
	var target struct{ TargetID string }
	if err := json.Unmarshal(created, &target); err != nil {
		t.Fatal(err)
	}
	attached, err := call("Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, "")
	if err != nil {
		t.Fatal(err)
	}
	var session struct{ SessionID string }
	if err := json.Unmarshal(attached, &session); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		result, err := call("Runtime.evaluate", map[string]any{"expression": `new Promise(resolve => { setTimeout(() => resolve('FAIL: timed out at ' + document.querySelector('#browser-result')?.dataset.stage), 20000); const check = () => { const text = document.querySelector('#browser-result')?.textContent; if (text && text !== 'RUNNING') resolve(text); else setTimeout(check, 25); }; check(); })`, "awaitPromise": true, "returnByValue": true}, session.SessionID)
		if err != nil && (strings.Contains(err.Error(), "Execution context was destroyed") || strings.Contains(err.Error(), "Inspected target navigated")) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		var reply struct {
			Result           struct{ Value string }
			ExceptionDetails json.RawMessage
		}
		if err := json.Unmarshal(result, &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Result.Value != "PASS" {
			t.Fatalf("browser regression failed: %s %s", reply.Result.Value, reply.ExceptionDetails)
		}
		return
	}
	t.Fatal("browser navigated without completing its assertions")
}
