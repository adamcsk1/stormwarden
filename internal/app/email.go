package app

import (
	"bytes"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
)

//go:embed mail/*.html
var mailFiles embed.FS

var mailTemplate = template.Must(template.ParseFS(mailFiles, "mail/message.html"))

func renderMailHTML(subject, body string, digest *mailDigest) ([]byte, error) {
	var sections [][]string
	for _, section := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n\n") {
		if strings.TrimSpace(section) != "" {
			sections = append(sections, strings.Split(strings.TrimRight(section, "\n"), "\n"))
		}
	}
	var out bytes.Buffer
	err := mailTemplate.Execute(&out, struct {
		Title    string
		Sections [][]string
		Digest   *mailDigest
	}{strings.TrimPrefix(subject, "[stormwarden] "), sections, digest})
	return out.Bytes(), err
}

func formatSMTPMessage(from, to, subject, body string, digest *mailDigest) ([]byte, error) {
	subject = sanitizeHeader(subject)
	html, err := renderMailHTML(subject, body, digest)
	if err != nil {
		return nil, err
	}
	logo, err := webFiles.ReadFile("web/static/icon-192.png")
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	related := multipart.NewWriter(&out)
	fmt.Fprintf(&out, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/related; type=\"multipart/alternative\"; boundary=%q\r\n\r\n", sanitizeHeader(from), sanitizeHeader(to), mime.QEncoding.Encode("UTF-8", subject), related.Boundary())

	var alternatives bytes.Buffer
	alternative := multipart.NewWriter(&alternatives)
	for _, part := range []struct{ kind, content string }{{"text/plain", body}, {"text/html", string(html)}} {
		writer, err := alternative.CreatePart(textproto.MIMEHeader{"Content-Type": {part.kind + "; charset=UTF-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
		if err != nil {
			return nil, err
		}
		encoded := quotedprintable.NewWriter(writer)
		if _, err := encoded.Write([]byte(part.content)); err != nil {
			return nil, err
		}
		if err := encoded.Close(); err != nil {
			return nil, err
		}
	}
	if err := alternative.Close(); err != nil {
		return nil, err
	}
	writer, err := related.CreatePart(textproto.MIMEHeader{"Content-Type": {fmt.Sprintf("multipart/alternative; boundary=%q", alternative.Boundary())}})
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(alternatives.Bytes()); err != nil {
		return nil, err
	}
	writer, err = related.CreatePart(textproto.MIMEHeader{"Content-Type": {"image/png"}, "Content-ID": {"<stormwarden-logo>"}, "Content-Disposition": {`inline; filename="stormwarden-logo.png"`}, "Content-Transfer-Encoding": {"base64"}})
	if err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(logo)
	for len(encoded) > 0 {
		n := min(76, len(encoded))
		if _, err := fmt.Fprintf(writer, "%s\r\n", encoded[:n]); err != nil {
			return nil, err
		}
		encoded = encoded[n:]
	}
	if err := related.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
