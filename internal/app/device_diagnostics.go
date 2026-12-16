package app

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// Only allowlisted values belong here: never copy credentials, URLs or response text.
type deviceDiagnostic struct {
	attemptStart time.Time

	Source      string    `json:"source,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	Operation   string    `json:"operation"`
	Trigger     string    `json:"trigger"`
	Stage       string    `json:"stage"`
	Result      string    `json:"result"`
	Status      int       `json:"http_status,omitempty"`
	ElapsedMS   float64   `json:"elapsed_ms"`
	LockWaitMS  float64   `json:"lock_wait_ms"`
	TimeoutMS   float64   `json:"timeout_ms"`
	Reused      *bool     `json:"connection_reused,omitempty"`
	TCPMS       *float64  `json:"tcp_ms,omitempty"`
	TLSMS       *float64  `json:"tls_ms,omitempty"`
	FirstByteMS *float64  `json:"first_byte_ms,omitempty"`
}

type deviceAttemptKey struct{}
type deviceAttempt struct {
	trigger  string
	lockWait time.Duration
	records  []deviceDiagnostic
}

// The outermost caller flushes after releasing client, modem and incident locks.
func collectDeviceDiagnostics(ctx context.Context, trigger string, record func(deviceDiagnostic)) (context.Context, func()) {
	if _, ok := ctx.Value(deviceAttemptKey{}).(*deviceAttempt); ok {
		return ctx, func() {}
	}
	attempt := &deviceAttempt{trigger: trigger}
	started := time.Now()
	return context.WithValue(ctx, deviceAttemptKey{}, attempt), func() {
		if record != nil {
			for _, d := range attempt.records {
				d.attemptStart = started
				record(d)
			}
		}
	}
}

func deviceErrorCategory(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "timeout"
	}
	var status deviceHTTPError
	if errors.As(err, &status) {
		return fmt.Sprintf("http_%d", int(status))
	}
	return "request_failed"
}

func (a *App) recordDeviceDiagnostic(d deviceDiagnostic) {
	d.Source = a.deviceID()
	a.logger.Info("device request", "diagnostic", d)
	raw, err := json.Marshal(d)
	if err != nil {
		return
	}
	// Request context often expired; persist with a separate bounded context.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	root := a.historyOwner()
	root.dataMu.RLock()
	defer root.dataMu.RUnlock()
	// Plugin records are timestamped on receipt, possibly after a history clear.
	if d.attemptStart.Before(root.historyClearedAt) {
		return
	}
	if _, err := a.db.ExecContext(ctx, `INSERT INTO teltonika_diagnostics(created_at, record) VALUES (?, ?)`, dbTime(d.CreatedAt), string(raw)); err != nil {
		a.logger.Error("device diagnostic persistence failed")
	}
}

func zipDeviceDiagnostics(ctx context.Context, tx *sql.Tx, zw *zip.Writer, from, to, name, source string) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT json_set(record,'$.source',COALESCE(json_extract(record,'$.source'),'teltonika')) FROM teltonika_diagnostics WHERE created_at>=? AND created_at<? AND (?='' OR COALESCE(json_extract(record,'$.source'),'teltonika')=?) ORDER BY created_at,id`, from, to, source, source)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		if _, err := w.Write([]byte(raw + "\n")); err != nil {
			return err
		}
	}
	return rows.Err()
}
