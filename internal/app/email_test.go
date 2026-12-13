package app

import (
	"bytes"
	"encoding/base64"
	"html"
	"image/png"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
)

func TestBrandedEmailAlternativesAndInlineLogo(t *testing.T) {
	for _, title := range []string{"1 issue on test-host", "Teltonika connection recovery", "test email"} {
		t.Run(title, func(t *testing.T) {
			body := "Original attempt: 2026-11-30 10:00:00 UTC\nReason: LTE fallback\n\n<script>alert('unsafe')</script> & résumé\n"
			raw, err := formatSMTPMessage("a@example.test", "b@example.test", "[stormwarden] "+title, body, nil)
			if err != nil {
				t.Fatal(err)
			}
			message, err := mail.ReadMessage(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			kind, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
			if err != nil || kind != "multipart/related" {
				t.Fatalf("outer MIME=%s %v", kind, err)
			}
			if params["type"] != "multipart/alternative" {
				t.Fatal("related MIME root type missing")
			}
			related := multipart.NewReader(message.Body, params["boundary"])
			part, err := related.NextPart()
			if err != nil {
				t.Fatal(err)
			}
			kind, params, err = mime.ParseMediaType(part.Header.Get("Content-Type"))
			if err != nil || kind != "multipart/alternative" {
				t.Fatalf("alternatives=%s %v", kind, err)
			}
			alternatives := multipart.NewReader(part, params["boundary"])
			for _, want := range []string{"text/plain", "text/html"} {
				p, err := alternatives.NextRawPart()
				if err != nil {
					t.Fatal(err)
				}
				kind, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
				if kind != want {
					t.Fatalf("part=%s want=%s", kind, want)
				}
				decoded, err := io.ReadAll(quotedprintable.NewReader(p))
				if err != nil {
					t.Fatal(err)
				}
				text := strings.ReplaceAll(string(decoded), "\r\n", "\n")
				if want == "text/plain" && text != body {
					t.Fatalf("plain text changed: %q", text)
				}
				if want == "text/html" {
					for _, value := range []string{title, "cid:stormwarden-logo", "#081210", "#e9f4ef", "#27443b"} {
						if !strings.Contains(text, value) {
							t.Errorf("missing %q", value)
						}
					}
					if strings.Contains(text, "<script>") {
						t.Error("unescaped HTML")
					}
					if strings.Contains(text, "border-radius") {
						t.Error("email contains nested card styling")
					}
					for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
						if !strings.Contains(html.UnescapeString(text), line) {
							t.Errorf("HTML lost %q", line)
						}
					}
				}
			}
			if _, err := alternatives.NextPart(); err != io.EOF {
				t.Fatalf("unexpected MIME alternative: %v", err)
			}
			logo, err := related.NextPart()
			if err != nil {
				t.Fatal(err)
			}
			if logo.Header.Get("Content-ID") != "<stormwarden-logo>" {
				t.Fatal("logo CID mismatch")
			}
			if _, err := png.Decode(base64.NewDecoder(base64.StdEncoding, logo)); err != nil {
				t.Fatalf("invalid inline PNG: %v", err)
			}
			if _, err := related.NextPart(); err != io.EOF {
				t.Fatalf("unexpected related part: %v", err)
			}
		})
	}
}
