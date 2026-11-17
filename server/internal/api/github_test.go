package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/k4ran909/webssh/internal/config"
)

// fakeGitHub answers the OAuth token exchange and the user API for one user.
func fakeGitHub(t *testing.T, id int64, login, email string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code") != "good" || r.Form.Get("client_secret") != "shh" {
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad_verification_code"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gho_test"})
	})
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer gho_test" {
				http.Error(w, "no", 401)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /user", auth(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "login": login})
	}))
	mux.HandleFunc("GET /user/emails", auth(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{"email": "other@example.com", "primary": false, "verified": true}, {"email": email, "primary": true, "verified": true}})
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// githubRoundTrip runs start → (GitHub) → callback and returns where the
// gateway sends the browser afterwards.
func (c *client) githubRoundTrip(t *testing.T, mode, code string) string {
	t.Helper()
	nr := &http.Client{Jar: c.http.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := nr.Get(c.e.srv.URL + "/api/auth/github/start?mode=" + mode)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc == nil || loc.Query().Get("state") == "" {
		t.Fatalf("start redirect: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if cb := loc.Query().Get("redirect_uri"); cb != c.e.srv.URL+"/api/auth/github/callback" {
		t.Fatalf("redirect_uri %q", cb)
	}
	res, err = nr.Get(c.e.srv.URL + "/api/auth/github/callback?code=" + code + "&state=" + loc.Query().Get("state"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.Header.Get("Location")
}

func TestGitHubSignIn(t *testing.T) {
	gh := fakeGitHub(t, 4242, "octo", "octo@example.com")
	e := newEnv(t, func(c *config.Config) { c.GitHubClientID = "id"; c.GitHubClientSecret = "shh" })
	e.api.SetGitHubEndpoints(GitHubEndpoints{Authorize: gh.URL + "/authorize", Token: gh.URL + "/token", API: gh.URL})

	var s sessionResp
	e.client().do("GET", "/api/session", nil, &s)
	if !s.GitHub {
		t.Fatal("GitHub sign-in should be advertised")
	}

	// A forged state is refused.
	c := e.client()
	nr := &http.Client{Jar: c.http.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, _ := nr.Get(e.srv.URL + "/api/auth/github/callback?code=good&state=forged")
	if !strings.Contains(res.Header.Get("Location"), "github=error") {
		t.Fatalf("forged state: %q", res.Header.Get("Location"))
	}

	// Unknown GitHub account → sign up (the first account), which links it.
	if loc := c.githubRoundTrip(t, "login", "good"); loc != "/?github=signup" {
		t.Fatalf("unlinked: %q", loc)
	}
	var pend struct {
		Kind, Login, Email string
		SignupOpen         bool
	}
	if code := c.do("GET", "/api/auth/github/pending", nil, &pend); code != 200 || pend.Kind != "signup" || pend.Email != "octo@example.com" || !pend.SignupOpen {
		t.Fatalf("pending: %d %+v", code, pend)
	}
	if _, code := c.signupWith("octo@example.com", map[string]any{"github": true, "publicKey": rnd(91), "encPrivateKey": rnd(160)}); code != 200 {
		t.Fatalf("signup: %d", code)
	}
	var me struct{ Login string }
	c.do("GET", "/api/me/github", nil, &me)
	if me.Login != "octo" {
		t.Fatalf("linked: %+v", me)
	}

	// A new browser signs in with GitHub alone (no 2FA yet).
	b := e.client()
	if loc := b.githubRoundTrip(t, "login", "good"); loc != "/" {
		t.Fatalf("login: %q", loc)
	}
	var s2 sessionResp
	b.do("GET", "/api/session", nil, &s2)
	if s2.User == nil || s2.User.Email != "octo@example.com" || s2.Keys == nil {
		t.Fatalf("session after GitHub: %+v", s2)
	}

	// With 2FA on, GitHub alone isn't enough.
	var setup struct{ Secret string }
	c.do("POST", "/api/auth/totp/setup", map[string]string{}, &setup)
	secret, _ := b32.DecodeString(setup.Secret)
	c.do("POST", "/api/auth/totp/enable", map[string]string{"code": totpCode(secret, time.Now().Unix()/totpPeriod)}, nil)
	d := e.client()
	if loc := d.githubRoundTrip(t, "login", "good"); loc != "/?github=totp" {
		t.Fatalf("2FA account: %q", loc)
	}
	var s3 sessionResp
	d.do("GET", "/api/session", nil, &s3)
	if s3.User != nil {
		t.Fatal("signed in before the 2FA code")
	}
	if code := d.do("POST", "/api/auth/github/finish", map[string]string{"totp": "000000"}, nil); code != 401 {
		t.Fatalf("wrong code: %d", code)
	}
	if code := d.do("POST", "/api/auth/github/finish", map[string]string{"totp": totpCode(secret, time.Now().Unix()/totpPeriod+1)}, nil); code != 200 {
		t.Fatalf("finish: %d", code)
	}

	// Unlinking stops GitHub sign-in.
	c.do("DELETE", "/api/me/github", nil, nil)
	if loc := e.client().githubRoundTrip(t, "login", "good"); loc != "/?github=signup" {
		t.Fatalf("after unlink: %q", loc)
	}
	// A bad code is reported, not crashed on.
	if loc := e.client().githubRoundTrip(t, "login", "bad"); loc != "/?github=error" {
		t.Fatalf("bad code: %q", loc)
	}
}
