package app

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const refreshIdleTimeout = 30 * 24 * time.Hour

const refreshSchema = `CREATE TABLE IF NOT EXISTS refresh_sessions (
	id TEXT PRIMARY KEY, current_hash BLOB NOT NULL, previous_hash BLOB,
	overlap_until INTEGER NOT NULL DEFAULT 0, deadline INTEGER NOT NULL
)`

type session struct{ ID, CSRF string }

type sessionStore struct {
	key []byte
	now func() time.Time
}

func keyedDigest(key []byte, purpose, value string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose + "\x00" + value))
	return mac.Sum(nil)
}

func newSessionStore(db *sql.DB, password string) (*sessionStore, error) {
	seedCandidate, err := randomToken()
	if err != nil {
		return nil, err
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT OR IGNORE INTO session_key(id,seed) VALUES(1,?)`, []byte(seedCandidate)); err != nil {
		return nil, err
	}
	var seed, storedCheck []byte
	if err := tx.QueryRow(`SELECT seed,password_check FROM session_key WHERE id=1`).Scan(&seed, &storedCheck); err != nil {
		return nil, err
	}
	if len(storedCheck) == 0 {
		seed = []byte(seedCandidate)
	}
	key, err := pbkdf2.Key(sha256.New, password, seed, 600_000, 32)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(storedCheck, keyedDigest(key, "password-check", "")) {
		if len(storedCheck) != 0 {
			// A fresh seed prevents rollback to an old password from restoring its signing key.
			seed = []byte(seedCandidate)
			key, err = pbkdf2.Key(sha256.New, password, seed, 600_000, 32)
			if err != nil {
				return nil, err
			}
		}
		if _, err := tx.Exec(`UPDATE session_key SET seed=?,password_check=? WHERE id=1`, seed, keyedDigest(key, "password-check", "")); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM refresh_sessions`); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &sessionStore{key: key, now: time.Now}, nil
}

func (s *sessionStore) session(id string) session {
	return session{id, base64.RawURLEncoding.EncodeToString(keyedDigest(s.key, "csrf", id))}
}

func (s *sessionStore) get(access string) (session, bool) {
	var claims jwt.RegisteredClaims
	_, err := jwt.ParseWithClaims(access, &claims, func(token *jwt.Token) (any, error) {
		return s.key, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer("stormwarden"), jwt.WithAudience("dashboard"),
		jwt.WithExpirationRequired(), jwt.WithTimeFunc(s.now))
	if err != nil || claims.ID == "" {
		return session{}, false
	}
	return s.session(claims.ID), true
}

func (a *App) sessionCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: a.withBase("/"), MaxAge: age,
		HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
}

func (a *App) issueCookies(w http.ResponseWriter, id, secret string, now, deadline int64) error {
	exp := min(now+900, deadline)
	claims := jwt.RegisteredClaims{ID: id, Issuer: "stormwarden", Audience: jwt.ClaimStrings{"dashboard"}, ExpiresAt: jwt.NewNumericDate(time.Unix(exp, 0))}
	access, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(a.sessions.key)
	if err != nil {
		return err
	}
	a.sessionCookie(w, "ia_session", access, int(exp-now))
	a.sessionCookie(w, "ia_refresh", id+"."+secret, int(deadline-now))
	return nil
}

func (a *App) startSession(w http.ResponseWriter, r *http.Request) error {
	id, err := randomToken()
	if err != nil {
		return err
	}
	secret, err := randomToken()
	if err != nil {
		return err
	}
	now := a.sessions.now()
	id = "d-" + id
	deadline := now.Add(refreshIdleTimeout).Unix()
	hash := keyedDigest(a.sessions.key, "refresh", secret)
	if _, err := a.db.ExecContext(r.Context(), `INSERT INTO refresh_sessions(id,current_hash,deadline) VALUES(?,?,?)`, id, hash, deadline); err != nil {
		return err
	}
	return a.issueCookies(w, id, secret, now.Unix(), deadline)
}

func (a *App) requestSession(w http.ResponseWriter, r *http.Request) (session, error) {
	if cookie, err := r.Cookie("ia_session"); err == nil {
		if s, ok := a.sessions.get(cookie.Value); ok {
			// A renewal response can arrive after logout has cleared the browser cookies.
			var active int
			err := a.db.QueryRowContext(r.Context(), `SELECT 1 FROM refresh_sessions WHERE id=? AND deadline>?`, s.ID, a.sessions.now().Unix()).Scan(&active)
			if !errors.Is(err, sql.ErrNoRows) {
				return s, err
			}
		}
	}
	cookie, err := r.Cookie("ia_refresh")
	if err != nil {
		return session{}, sql.ErrNoRows
	}
	id, secret, ok := strings.Cut(cookie.Value, ".")
	if !ok || len(id) != 45 || len(secret) != 43 || !strings.HasPrefix(id, "d-") {
		return session{}, sql.ErrNoRows
	}
	store := a.sessions
	refreshedAt := store.now()
	now := refreshedAt.Unix()
	db, key := a.db, store.key
	hash := keyedDigest(key, "refresh", secret)
	if r.Method == http.MethodPost && r.URL.Path == "/logout" {
		// Authenticate without rotating: logout checks CSRF before revoking the record.
		var found int
		err := db.QueryRowContext(r.Context(), `SELECT 1 FROM refresh_sessions WHERE id=? AND deadline>?
			AND (current_hash=? OR (previous_hash=? AND overlap_until>?))`, id, now, hash, hash, now).Scan(&found)
		return store.session(id), err
	}
	// Concurrent requests carrying the same old cookie must receive the same successor.
	next := base64.RawURLEncoding.EncodeToString(keyedDigest(key, "rotate", secret))
	var deadline int64
	// Presenting the successor acknowledges delivery and retires its predecessor.
	// Until then a retry can recover the same successor within the old cookie's lifetime.
	err = db.QueryRowContext(r.Context(), `UPDATE refresh_sessions SET previous_hash=current_hash,current_hash=?,overlap_until=deadline,deadline=?
		WHERE id=? AND current_hash=? AND deadline>? RETURNING deadline`,
		keyedDigest(key, "refresh", next), refreshedAt.Add(refreshIdleTimeout).Unix(), id, hash, now).Scan(&deadline)
	if errors.Is(err, sql.ErrNoRows) {
		err = db.QueryRowContext(r.Context(), `SELECT deadline FROM refresh_sessions
			WHERE id=? AND deadline>? AND overlap_until>? AND previous_hash=?`,
			id, now, now, hash).Scan(&deadline)
	}
	if err != nil {
		return session{}, err
	}
	return store.session(id), a.issueCookies(w, id, next, now, deadline)
}
