package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sessionRequest(h http.Handler, method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSessionRotation(t *testing.T) {
	a := newTestApp(t)
	a.cfg.BaseHref = "/storm/"
	a.cfg.CookieSecure = true
	now := time.Now()
	a.sessions.now = func() time.Time { return now }
	h := a.routes()
	start := now
	login := sessionRequest(h, "POST", "/storm/login", "password=correct-password")
	cookies := login.Result().Cookies()
	if login.Code != 303 || len(cookies) != 2 || cookies[0].MaxAge != 900 || cookies[1].MaxAge != 30*86400 {
		t.Fatal("incorrect login cookie lifetimes")
	}
	for _, c := range cookies {
		if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/storm/" {
			t.Fatal("incorrect cookie scope or flags")
		}
	}
	s, ok := a.sessions.get(cookies[0].Value)
	if !ok {
		t.Fatal("invalid access token")
	}
	bad := *cookies[0]
	bad.Value = "x" + bad.Value
	if sessionRequest(h, "GET", "/storm/ui/settings", "", &bad).Code != 401 {
		t.Fatal("accepted malformed access token")
	}
	now = now.Add(15 * time.Minute)
	if sessionRequest(h, "GET", "/storm/ui/settings", "", cookies[0]).Code != 401 {
		t.Fatal("accepted expired access token")
	}
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { results <- sessionRequest(h, "GET", "/storm/login", "", cookies...) }()
	}
	first, second := <-results, <-results
	rotated := first.Result().Cookies()
	other := second.Result().Cookies()
	if first.Code != 303 || second.Code != 303 || len(rotated) != 2 || len(other) != 2 ||
		rotated[1].Value != other[1].Value || rotated[1].Value == cookies[1].Value {
		t.Fatal("parallel renewals did not issue the same successor")
	}
	// Neither response reached the browser before it went offline.
	now = now.Add(2 * time.Hour)
	retry := sessionRequest(h, "GET", "/storm/login", "", cookies...)
	recovered := retry.Result().Cookies()
	if retry.Code != 303 || len(recovered) != 2 || recovered[1].Value != rotated[1].Value ||
		recovered[1].MaxAge != 30*86400-2*3600 {
		t.Fatal("retry did not recover the successor with its original deadline")
	}
	now = now.Add(15 * time.Minute)
	confirmed := sessionRequest(h, "GET", "/storm/login", "", recovered...)
	rotated = confirmed.Result().Cookies()
	if confirmed.Code != 303 || len(rotated) != 2 || rotated[1].Value == recovered[1].Value {
		t.Fatal("recovered refresh token did not rotate")
	}
	if sessionRequest(h, "GET", "/storm/ui/settings", "", cookies[1]).Code != 401 {
		t.Fatal("accepted predecessor after browser used its replacement")
	}
	now = start.Add(30*24*time.Hour + time.Second)
	if sessionRequest(h, "GET", "/storm/ui/settings", "", cookies[1]).Code != 401 {
		t.Fatal("accepted old refresh token after overlap")
	}
	w := sessionRequest(h, "POST", "/storm/ui/annotations", "note=renewed&csrf="+s.CSRF, rotated...)
	last := w.Result().Cookies()
	if w.Code != 200 || len(last) != 2 || last[0].MaxAge != 900 || last[1].MaxAge != 30*86400 {
		t.Fatalf("form failed across renewal or idle deadline not extended: %d", w.Code)
	}
	now = now.Add(30 * 24 * time.Hour)
	if sessionRequest(h, "GET", "/storm/ui/settings", "", last...).Code != 401 {
		t.Fatal("accepted cookies after 30 days without refresh")
	}
}

func TestSessionRestartAndLogout(t *testing.T) {
	a := newTestApp(t)
	h := a.routes()
	login := func() []*http.Cookie {
		t.Helper()
		result := sessionRequest(h, "POST", "/login", "password=correct-password")
		cookies := result.Result().Cookies()
		if len(cookies) != 2 {
			t.Fatal("missing login cookies")
		}
		return cookies
	}
	remembered, other := login(), login()
	s, _ := a.sessions.get(remembered[0].Value)
	restart := func(password string) {
		t.Helper()
		cfg, logger := a.cfg, a.logger
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		cfg.Password = password
		var err error
		a, err = New(cfg, logger)
		if err != nil {
			t.Fatal(err)
		}
		reopened := a
		t.Cleanup(func() { reopened.Close() })
		h = a.routes()
	}
	restart("correct-password")
	if sessionRequest(h, "GET", "/login", "", remembered[0]).Code != 303 {
		t.Fatal("incorrect session behavior after restart")
	}
	future := time.Now().Add(time.Hour)
	a.sessions.now = func() time.Time { return future }
	// A poll renewed just before logout, but the browser has not received its response yet.
	poll := sessionRequest(h, "GET", "/login", "", remembered...)
	lateCookies := poll.Result().Cookies()
	if poll.Code != 303 || len(lateCookies) != 2 {
		t.Fatal("poll did not renew")
	}
	if sessionRequest(h, "POST", "/logout", "csrf="+s.CSRF, remembered...).Code != 303 ||
		sessionRequest(h, "GET", "/ui/settings", "", remembered...).Code != 401 {
		t.Fatal("logout with expired access failed to revoke refresh")
	}
	if sessionRequest(h, "GET", "/ui/settings", "", lateCookies...).Code != 401 {
		t.Fatal("late poll response restored a logged-out session")
	}
	device := sessionRequest(h, "GET", "/login", "", other[1])
	active := device.Result().Cookies()
	if device.Code != 303 || len(active) != 2 {
		t.Fatal("logout revoked another device")
	}
	restart("new-password")
	var rows int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM refresh_sessions`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("password change left refresh records: count=%d err=%v", rows, err)
	}
	for _, password := range []string{"new-password", "correct-password"} {
		restart(password)
		for _, cookie := range active {
			if sessionRequest(h, "GET", "/ui/settings", "", cookie).Code != 401 {
				t.Fatalf("old %s accepted after password rotation", cookie.Name)
			}
		}
	}
}
