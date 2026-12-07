package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/morgn404/WebSSH/internal/store"
)

// Sign in with GitHub. GitHub only replaces the email-and-password step:
// the vault is still encrypted with the master password, which never leaves
// the browser, so after a GitHub sign-in the app shows the lock screen.
//
//	/api/auth/github/start?mode=login|link → github.com → /api/auth/github/callback
//
// A login for an account with 2FA, or a GitHub account that isn't linked yet,
// leaves a short-lived pending ticket (HttpOnly cookie) that the browser
// finishes with the TOTP code, or by creating an account.

const (
	stateCookie  = "webssh_gh_state"
	ticketCookie = "webssh_gh_ticket"
	oauthTTL     = 10 * time.Minute
)

// GitHubEndpoints are overridden in tests.
type GitHubEndpoints struct{ Authorize, Token, API string }

var defaultGitHub = GitHubEndpoints{
	Authorize: "https://github.com/login/oauth/authorize",
	Token:     "https://github.com/login/oauth/access_token",
	API:       "https://api.github.com",
}

type oauthState struct {
	mode    string // login | link
	userID  string // link: the account to connect
	expires time.Time
}

type ghTicket struct {
	kind     string // totp | signup
	userID   string // totp: the account that passed GitHub
	githubID int64
	login    string
	email    string // signup: GitHub's verified primary email
	expires  time.Time
}

type githubFlow struct {
	mu      sync.Mutex
	states  map[string]oauthState
	tickets map[string]ghTicket
	ep      GitHubEndpoints
	client  *http.Client
}

func newGitHubFlow() *githubFlow {
	return &githubFlow{states: map[string]oauthState{}, tickets: map[string]ghTicket{}, ep: defaultGitHub,
		client: &http.Client{Timeout: 15 * time.Second}}
}

// SetGitHubEndpoints points the OAuth flow elsewhere (tests).
func (a *API) SetGitHubEndpoints(ep GitHubEndpoints) { a.gh.ep = ep }

func (a *API) githubEnabled() bool {
	return a.cfg.GitHubClientID != "" && a.cfg.GitHubClientSecret != ""
}

func (f *githubFlow) prune(now time.Time) {
	for k, v := range f.states {
		if now.After(v.expires) {
			delete(f.states, k)
		}
	}
	for k, v := range f.tickets {
		if now.After(v.expires) {
			delete(f.tickets, k)
		}
	}
}

func (a *API) githubRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth/github/start", a.githubStart)
	mux.HandleFunc("GET /api/auth/github/callback", a.githubCallback)
	mux.HandleFunc("GET /api/auth/github/pending", a.githubPending)
	mux.HandleFunc("POST /api/auth/github/finish", a.githubFinish)
	mux.Handle("GET /api/me/github", a.RequireUser(http.HandlerFunc(a.githubMe)))
	mux.Handle("DELETE /api/me/github", a.RequireUser(http.HandlerFunc(a.githubUnlink)))
}

func (a *API) publicURL(r *http.Request) string {
	if a.cfg.PublicURL != "" {
		return a.cfg.PublicURL
	}
	scheme := "http"
	if a.secureRequest(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (a *API) shortCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	// Lax: these must survive the top-level redirect back from github.com.
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/api/auth", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: a.secureRequest(r), MaxAge: maxAge})
}

func (a *API) githubStart(w http.ResponseWriter, r *http.Request) {
	if !a.githubEnabled() {
		http.Redirect(w, r, "/?github=off", http.StatusSeeOther)
		return
	}
	st := oauthState{mode: "login", expires: a.now().Add(oauthTTL)}
	if r.URL.Query().Get("mode") == "link" {
		p := a.lookup(r)
		if p == nil {
			http.Redirect(w, r, "/?github=error", http.StatusSeeOther)
			return
		}
		st.mode, st.userID = "link", p.user.ID
	}
	state := randomToken()
	a.gh.mu.Lock()
	a.gh.prune(a.now())
	a.gh.states[state] = st
	a.gh.mu.Unlock()
	a.shortCookie(w, r, stateCookie, state, int(oauthTTL.Seconds()))
	q := url.Values{
		"client_id":    {a.cfg.GitHubClientID},
		"redirect_uri": {a.publicURL(r) + "/api/auth/github/callback"},
		"scope":        {"read:user user:email"},
		"state":        {state},
		"allow_signup": {"false"},
	}
	http.Redirect(w, r, a.gh.ep.Authorize+"?"+q.Encode(), http.StatusSeeOther)
}

type ghUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// githubIdentity exchanges the code and reads who signed in, plus their
// verified primary email.
func (a *API) githubIdentity(ctx context.Context, r *http.Request, code string) (*ghUser, string, error) {
	form := url.Values{"client_id": {a.cfg.GitHubClientID}, "client_secret": {a.cfg.GitHubClientSecret},
		"code": {code}, "redirect_uri": {a.publicURL(r) + "/api/auth/github/callback"}}
	req, _ := http.NewRequestWithContext(ctx, "POST", a.gh.ep.Token, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := a.ghJSON(req, &tok); err != nil {
		return nil, "", err
	}
	if tok.AccessToken == "" {
		return nil, "", fmt.Errorf("github token: %s", tok.Error)
	}
	get := func(path string, v any) error {
		req, _ := http.NewRequestWithContext(ctx, "GET", a.gh.ep.API+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		req.Header.Set("Accept", "application/vnd.github+json")
		return a.ghJSON(req, v)
	}
	var u ghUser
	if err := get("/user", &u); err != nil {
		return nil, "", err
	}
	if u.ID == 0 {
		return nil, "", errors.New("github: no user id")
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	email := ""
	if get("/user/emails", &emails) == nil {
		for _, e := range emails {
			if e.Primary && e.Verified {
				email = strings.ToLower(e.Email)
			}
		}
	}
	return &u, email, nil
}

func (a *API) ghJSON(req *http.Request, v any) error {
	res, err := a.gh.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("github: %s", res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(v)
}

func (a *API) githubCallback(w http.ResponseWriter, r *http.Request) {
	back := func(result string) { http.Redirect(w, r, "/?github="+result, http.StatusSeeOther) }
	q := r.URL.Query()
	c, err := r.Cookie(stateCookie)
	a.shortCookie(w, r, stateCookie, "", -1)
	if err != nil || q.Get("state") == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(q.Get("state"))) != 1 {
		back("error")
		return
	}
	a.gh.mu.Lock()
	st, ok := a.gh.states[q.Get("state")]
	delete(a.gh.states, q.Get("state"))
	a.gh.mu.Unlock()
	if !ok || a.now().After(st.expires) {
		back("error")
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		back("cancelled")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	gu, email, err := a.githubIdentity(ctx, r, q.Get("code"))
	if err != nil {
		a.log.Warn("github sign-in failed", "err", err)
		back("error")
		return
	}

	if st.mode == "link" {
		err := a.db.LinkGitHub(r.Context(), store.GitHubLink{UserID: st.userID, GitHubID: gu.ID, Login: gu.Login})
		if errors.Is(err, store.ErrExists) {
			back("taken")
			return
		}
		if err != nil {
			a.fail(w, err)
			return
		}
		a.Record(st.userID, "github.linked", a.ClientIP(r), map[string]string{"login": gu.Login})
		back("linked")
		return
	}

	u, err := a.db.UserByGitHub(r.Context(), gu.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		a.fail(w, err)
		return
	}
	if u == nil {
		// Not linked: offer to create an account (sign-up rules still apply).
		a.pendingTicket(w, r, ghTicket{kind: "signup", githubID: gu.ID, login: gu.Login, email: email})
		back("signup")
		return
	}
	if u.TOTPSecret != nil {
		a.pendingTicket(w, r, ghTicket{kind: "totp", userID: u.ID, githubID: gu.ID, login: gu.Login})
		back("totp")
		return
	}
	if err := a.startSession(w, r, u.ID); err != nil {
		a.fail(w, err)
		return
	}
	a.Record(u.ID, "login", a.ClientIP(r), map[string]string{"method": "github", "github": gu.Login, "userAgent": r.UserAgent()})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *API) pendingTicket(w http.ResponseWriter, r *http.Request, t ghTicket) {
	t.expires = a.now().Add(oauthTTL)
	id := randomToken()
	a.gh.mu.Lock()
	a.gh.tickets[id] = t
	a.gh.mu.Unlock()
	a.shortCookie(w, r, ticketCookie, id, int(oauthTTL.Seconds()))
}

// ticket returns the pending GitHub ticket for this browser, if any.
func (a *API) ticket(r *http.Request) (string, *ghTicket) {
	c, err := r.Cookie(ticketCookie)
	if err != nil {
		return "", nil
	}
	a.gh.mu.Lock()
	defer a.gh.mu.Unlock()
	t, ok := a.gh.tickets[c.Value]
	if !ok || a.now().After(t.expires) {
		return "", nil
	}
	return c.Value, &t
}

func (a *API) dropTicket(w http.ResponseWriter, r *http.Request, id string) {
	a.gh.mu.Lock()
	delete(a.gh.tickets, id)
	a.gh.mu.Unlock()
	a.shortCookie(w, r, ticketCookie, "", -1)
}

func (a *API) githubPending(w http.ResponseWriter, r *http.Request) {
	_, t := a.ticket(r)
	if t == nil {
		writeErr(w, http.StatusNotFound, "NO_PENDING", "That GitHub sign-in has expired. Try again.")
		return
	}
	out := map[string]any{"kind": t.kind, "login": t.login}
	if t.kind == "signup" {
		out["email"] = t.email
		if t.email != "" {
			if _, err := a.db.UserByEmail(r.Context(), t.email); err == nil {
				out["exists"] = true // sign in with the password, then connect GitHub
			}
		}
		out["signupOpen"] = a.signupOpen(r)
	}
	writeJSON(w, http.StatusOK, out)
}

// githubFinish completes a GitHub login for an account with 2FA.
func (a *API) githubFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TOTP string `json:"totp"`
	}
	if !decode(w, r, &req) {
		return
	}
	id, t := a.ticket(r)
	if t == nil || t.kind != "totp" {
		writeErr(w, http.StatusNotFound, "NO_PENDING", "That GitHub sign-in has expired. Try again.")
		return
	}
	if a.rateLimited(w, r, "login:gh:"+t.userID) {
		return
	}
	u, err := a.db.UserByID(r.Context(), t.userID)
	if err != nil {
		a.fail(w, err)
		return
	}
	ok, err := a.checkTOTP(r, u, req.TOTP)
	if err != nil {
		a.fail(w, err)
		return
	}
	if !ok {
		a.Record(u.ID, "login.failed", a.ClientIP(r), map[string]string{"reason": "totp", "method": "github"})
		writeErr(w, http.StatusUnauthorized, "TOTP_INVALID", "That code is wrong or was already used.")
		return
	}
	a.dropTicket(w, r, id)
	if err := a.startSession(w, r, u.ID); err != nil {
		a.fail(w, err)
		return
	}
	a.Record(u.ID, "login", a.ClientIP(r), map[string]string{"method": "github", "github": t.login, "userAgent": r.UserAgent()})
	writeJSON(w, http.StatusOK, a.toSession(r, u))
}

func (a *API) githubMe(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"enabled": a.githubEnabled()}
	if l, err := a.db.GitHubForUser(r.Context(), current(r.Context()).user.ID); err == nil {
		out["login"] = l.Login
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) githubUnlink(w http.ResponseWriter, r *http.Request) {
	p := current(r.Context())
	if err := a.db.UnlinkGitHub(r.Context(), p.user.ID); err != nil {
		a.fail(w, err)
		return
	}
	a.Record(p.user.ID, "github.unlinked", a.ClientIP(r), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// linkPendingSignup connects GitHub to an account just created from a
// pending GitHub sign-up (called by signup when the request asks for it).
func (a *API) linkPendingSignup(w http.ResponseWriter, r *http.Request, userID, email string) {
	id, t := a.ticket(r)
	if t == nil || t.kind != "signup" || (t.email != "" && !strings.EqualFold(t.email, email)) {
		return
	}
	if err := a.db.LinkGitHub(r.Context(), store.GitHubLink{UserID: userID, GitHubID: t.githubID, Login: t.login}); err == nil {
		a.Record(userID, "github.linked", a.ClientIP(r), map[string]string{"login": t.login})
	}
	a.dropTicket(w, r, id)
}
