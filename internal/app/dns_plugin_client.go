package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const dnsCorrelationCooldown = 5 * time.Minute

type dnsAPIClient struct {
	observe                   func(string, dnsResult, error)
	plugin                    *devicePlugin
	gate                      chan struct{}
	lastAttempt, blockedUntil time.Time
}

type healthCheckStatus struct {
	State     string
	Message   string
	CheckedAt time.Time
}

func newDNSAPIClient(plugin *devicePlugin) *dnsAPIClient {
	c := &dnsAPIClient{plugin: plugin, gate: make(chan struct{}, 1)}
	c.gate <- struct{}{}
	return c
}

type dnsResult struct {
	probeTime        time.Time
	CleanupUncertain *bool    `json:"cleanup_uncertain"`
	Failure          string   `json:"failure"`
	HTTPStatus       int      `json:"http_status"`
	PID              int      `json:"pid"`
	UptimeMS         *float64 `json:"uptime_ms"`
	Query            string   `json:"query"`
	Status           string   `json:"status"`
	Upstream         string   `json:"upstream"`
	Reply            string   `json:"reply"`
	ReplyTime        *float64 `json:"reply_time"`
	Types            []string `json:"types"`
}

// Called with the session gate held. A killed process cannot confirm logout.
func (c *dnsAPIClient) invoke(ctx context.Context, op string, args any) (dnsResult, error) {
	var result dnsResult
	var finishedAt time.Time
	raw, err := c.plugin.invoke(ctx, op, args, &finishedAt)
	if err == nil && (strictJSON(raw, &result) != nil || result.CleanupUncertain == nil) {
		err = errors.New("invalid DNS plugin result")
		result = dnsResult{}
	}
	if !finishedAt.IsZero() && (err != nil || *result.CleanupUncertain) {
		c.blockedUntil = time.Now().Add(30 * time.Minute)
	}
	if err != nil {
		return result, err
	}
	switch result.Failure {
	case "":
		if *result.CleanupUncertain {
			return result, errors.New("session cleanup unconfirmed")
		}
	case "authenticate", "queries", "messages", "logout", "health":
		if result.HTTPStatus >= 100 && result.HTTPStatus <= 599 {
			return result, fmt.Errorf("%s: HTTP %d", result.Failure, result.HTTPStatus)
		}
		return result, fmt.Errorf("%s failed", result.Failure)
	default:
		return result, errors.New("DNS API request failed")
	}
	return result, nil
}

func (c *dnsAPIClient) checkHealth(ctx context.Context) (_ string, checkErr error) {
	if err := c.lock(ctx); err != nil {
		return "", err
	}
	defer c.unlock()
	if time.Now().Before(c.blockedUntil) {
		return "", fmt.Errorf("API session checks paused until %s after an unconfirmed session cleanup", c.blockedUntil.Format(time.RFC3339))
	}
	result, err := c.invoke(ctx, "check_dns_health", nil)
	if c.observe != nil {
		defer func() { c.observe("health", result, checkErr) }()
	}
	if err != nil {
		return "", err
	}
	if result.PID <= 0 || (result.UptimeMS != nil && *result.UptimeMS < 0) {
		return "", errors.New("invalid resolver health result")
	}
	if result.UptimeMS == nil {
		return fmt.Sprintf("Resolver responding (PID %d)", result.PID), nil
	}
	return fmt.Sprintf("Resolver responding (PID %d, uptime %s)", result.PID, (time.Duration(*result.UptimeMS) * time.Millisecond).Round(time.Second)), nil
}

func (c *dnsAPIClient) correlate(ctx context.Context, probeTime time.Time, query string) (string, error) {
	if err := c.lock(ctx); err != nil {
		return "", err
	}
	defer c.unlock()
	now := time.Now()
	if now.Before(c.blockedUntil) || now.Sub(c.lastAttempt) < dnsCorrelationCooldown {
		return "", nil
	}
	c.lastAttempt = now
	result, err := c.invoke(ctx, "correlate_dns_query", map[string]any{"probe_ms": probeTime.UnixMilli(), "query": query})
	prefix := c.plugin.Name + " API "
	var evidence string
	switch result.Query {
	case "observed":
		evidence = fmt.Sprintf("query=observed status=%s upstream=%s reply=%s", evidenceValue(result.Status), evidenceValue(result.Upstream), evidenceValue(result.Reply))
		if result.ReplyTime != nil {
			evidence += fmt.Sprintf(" reply_time=%.1fms", *result.ReplyTime)
		}
	case "not_observed", "unavailable":
		evidence = "query=" + result.Query
	default:
		evidence = "unavailable"
		if err == nil {
			err = errors.New("invalid DNS query evidence")
		}
	}
	if len(result.Types) > 0 {
		evidence += "\n" + prefix + "diagnostic_types=" + displayDiagnosticTypes(result.Types)
	}
	if c.observe != nil {
		result.probeTime = probeTime
		c.observe("correlation", result, err)
	}
	return prefix + evidence, err
}

type dnsHealthCheck struct {
	done    chan struct{}
	status  healthCheckStatus
	waiters int
}

func (c *dnsAPIClient) lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.gate:
		if err := ctx.Err(); err != nil {
			c.unlock()
			return err
		}
		return nil
	}
}

func (c *dnsAPIClient) unlock() {
	c.gate <- struct{}{}
}

func displayDiagnosticTypes(values []string) string {
	types := make([]string, min(len(values), 3))
	for i := range types {
		types[i] = evidenceValue(values[i])
	}
	return strings.Join(types, ",")
}

func evidenceValue(value string) string {
	value = strings.Join(strings.Fields(value), "_")
	if value == "" {
		return "none"
	}
	return truncateEvidence(value, 200)
}

func truncateEvidence(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "..."
}
