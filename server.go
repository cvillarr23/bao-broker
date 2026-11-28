package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// RoleConfig maps a k8s-auth role allowed to ask for elevation to the facts
// its baseline token must carry and the policy an approval grants.
type RoleConfig struct {
	Role           string // k8s-auth role name, e.g. devbox-trial
	Namespace      string // bound ServiceAccount namespace
	ServiceAccount string // bound ServiceAccount name
	Baseline       string // baseline policy the caller's token must hold
	Elevated       string // policy minted on approval
}

type Broker struct {
	Bao       *Bao
	Store     *Store
	Notify    Notifier
	Log       *slog.Logger
	Roles     []RoleConfig
	TokenRole string // OpenBao token role, e.g. devbox-elevated

	PublicURL     string // approval UI origin, e.g. https://bao-broker.example.ts.net
	ApproverLogin string // if set, Tailscale-User-Login must equal it
	CSRFKey       []byte
	MaxTTL        time.Duration
}

var (
	sessionRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	pathRe    = regexp.MustCompile(`^secret/[A-Za-z0-9._/*-]{1,200}$`)
)

const maxReason = 200

// ---- API listener (:8080), reachable only from devbox namespaces ----

func (b *Broker) APIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/requests", b.handleCreate)
	mux.HandleFunc("GET /v1/requests/{id}/wait", b.handleWait)
	mux.HandleFunc("POST /v1/sessions/self/revoke", b.handleSelfRevoke)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func apiErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// authenticate proves the caller holds a live baseline token from an allowed
// role. The session name is the caller's own claim.
func (b *Broker) authenticate(r *http.Request) (Caller, *RoleConfig, error) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	session := r.Header.Get("X-Devbox-Session")
	if !ok || tok == "" {
		return Caller{}, nil, errors.New("missing bearer token")
	}
	if !sessionRe.MatchString(session) {
		return Caller{}, nil, errors.New("missing or invalid X-Devbox-Session")
	}
	id, err := b.Bao.LookupSelf(r.Context(), tok)
	if err != nil {
		return Caller{}, nil, fmt.Errorf("token lookup: %w", err)
	}
	for i := range b.Roles {
		rc := &b.Roles[i]
		if id.Role == rc.Role && id.SANamespace == rc.Namespace && id.SAName == rc.ServiceAccount &&
			slices.Contains(id.Policies, rc.Baseline) && id.TTL > 0 {
			return Caller{Role: rc.Role, Session: session}, rc, nil
		}
	}
	return Caller{}, nil, errors.New("token is not an allowed baseline token")
}

func (b *Broker) authOrReject(w http.ResponseWriter, r *http.Request) (Caller, *RoleConfig, bool) {
	c, rc, err := b.authenticate(r)
	if err != nil {
		b.Log.Warn("auth rejected", "event", "auth.rejected", "path", r.URL.Path, "error", err.Error())
		apiErr(w, http.StatusUnauthorized, "unauthorized")
		return Caller{}, nil, false
	}
	return c, rc, true
}

func cleanReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > maxReason {
		s = string(r[:maxReason])
	}
	return s
}

func (b *Broker) handleCreate(w http.ResponseWriter, r *http.Request) {
	c, rc, ok := b.authOrReject(w, r)
	if !ok {
		return
	}
	var in struct {
		Reason string   `json:"reason"`
		Paths  []string `json:"paths"`
		TTL    string   `json:"ttl"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		apiErr(w, http.StatusBadRequest, "bad json")
		return
	}
	reason := cleanReason(in.Reason)
	if reason == "" {
		apiErr(w, http.StatusBadRequest, "reason is required")
		return
	}
	if len(in.Paths) > 10 {
		apiErr(w, http.StatusBadRequest, "at most 10 paths")
		return
	}
	for _, p := range in.Paths {
		if !pathRe.MatchString(p) {
			apiErr(w, http.StatusBadRequest, "paths must look like secret/<path>")
			return
		}
	}
	ttl := time.Hour
	if in.TTL != "" {
		d, err := time.ParseDuration(in.TTL)
		if err != nil || d <= 0 || d > b.MaxTTL {
			apiErr(w, http.StatusBadRequest, "ttl must be a duration up to "+b.MaxTTL.String())
			return
		}
		ttl = d
	}
	req, links, err := b.Store.Create(c, rc.Elevated, reason, in.Paths, ttl)
	switch {
	case errors.Is(err, ErrPending):
		apiErr(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, ErrRateLimit):
		b.Log.Warn("rate limit", "event", "ratelimit.hit", "session", c.Session, "role", c.Role)
		apiErr(w, http.StatusTooManyRequests, err.Error())
		return
	case err != nil:
		apiErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	b.Log.Info("request created", "event", "request.created", "request_id", req.ID, "session", c.Session,
		"role", c.Role, "policy", req.Policy, "reason", reason, "paths", in.Paths, "ttl", ttl.String())

	// The token always gets req.Policy; the paths only tell the approver what the
	// agent says it needs. Say so, so an approval isn't read as path-scoped.
	paths := "none named"
	if len(in.Paths) > 0 {
		paths = strings.Join(in.Paths, ", ")
	}
	msg := Message{
		Title:    "OpenBao elevation: " + c.Session,
		Body:     fmt.Sprintf("%s\nGrants: policy %s (its full scope, not only the paths)\nPaths named (informational): %s\nAsked TTL: %s\nRole: %s · Request %s\nLinks expire in %s.", reason, req.Policy, paths, ttl, c.Role, req.ID, b.Store.limits.ApprovalWindow),
		Priority: 4,
		Tags:     []string{"key"},
		Actions: []ViewAction{
			{Label: "Approve 1h", URL: b.PublicURL + "/a/" + links[ActApprove1h]},
			{Label: "Approve 8h", URL: b.PublicURL + "/a/" + links[ActApprove8h]},
			{Label: "Deny", URL: b.PublicURL + "/a/" + links[ActDeny]},
		},
	}
	if err := b.Notify.Notify(r.Context(), msg); err != nil {
		b.Log.Error("ntfy failed", "event", "notify.failed", "request_id", req.ID, "error", err.Error())
		b.Store.Fail(req.ID, "could not notify the approver")
		apiErr(w, http.StatusBadGateway, "could not notify the approver")
		return
	}
	b.Log.Info("notification sent", "event", "notify.sent", "request_id", req.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"id": req.ID, "expires_at": req.ExpiresAt})
}

func (b *Broker) handleWait(w http.ResponseWriter, r *http.Request) {
	c, _, ok := b.authOrReject(w, r)
	if !ok {
		return
	}
	req, err := b.Store.Get(c, r.PathValue("id"))
	if err != nil {
		apiErr(w, http.StatusNotFound, "not found")
		return
	}
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	select {
	case <-req.done:
	case <-t.C:
		writeJSON(w, http.StatusOK, Result{Status: StatePending})
		return
	case <-r.Context().Done():
		return
	}
	res := b.Store.Collect(req)
	if res.WrapToken != "" {
		b.Log.Info("wrapped token delivered", "event", "token.delivered", "request_id", req.ID, "session", c.Session)
	}
	writeJSON(w, http.StatusOK, res)
}

func (b *Broker) handleSelfRevoke(w http.ResponseWriter, r *http.Request) {
	c, _, ok := b.authOrReject(w, r)
	if !ok {
		return
	}
	acc := b.Store.TakeActive(c)
	if acc == "" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "nothing to revoke"})
		return
	}
	if err := b.revoke(r.Context(), acc, c, "session"); err != nil {
		apiErr(w, http.StatusBadGateway, "revoke failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (b *Broker) revoke(ctx context.Context, accessor string, c Caller, by string) error {
	if err := b.Bao.RevokeAccessor(ctx, accessor); err != nil {
		b.Log.Error("revoke failed", "event", "token.revoke_failed", "session", c.Session, "accessor", accessor, "error", err.Error())
		return err
	}
	b.Log.Info("token revoked", "event", "token.revoked", "session", c.Session, "role", c.Role, "accessor", accessor, "by", by)
	_ = b.Notify.Notify(ctx, Message{
		Title: "OpenBao elevation revoked: " + c.Session, Body: "Revoked by " + by + ".", Priority: 3, Tags: []string{"wastebasket"},
	})
	return nil
}

// Sweep expires overdue requests; run it periodically.
func (b *Broker) Sweep(ctx context.Context) {
	for _, r := range b.Store.Expire() {
		b.Log.Info("request expired", "event", "request.expired", "request_id", r.ID, "session", r.Caller.Session)
		_ = b.Notify.Notify(ctx, Message{
			Title: "OpenBao elevation expired: " + r.Caller.Session, Body: "No decision on request " + r.ID + ".", Priority: 2,
		})
	}
}

// ---- Approval listener (:8081), reachable only through the tailnet Ingress ----

func (b *Broker) ApprovalHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /a/{token}", b.handleConfirm)
	mux.HandleFunc("POST /a/{token}", b.handleDecide)
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Write([]byte(styleCSS))
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: under no-referrer browsers send `Origin: null`
		// on form POSTs (Fetch spec), which fails sameOrigin. same-origin still keeps
		// the single-use link out of any other site's Referer.
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// approver returns who is approving, or "" if the request must be refused.
func (b *Broker) approver(r *http.Request) string {
	login := r.Header.Get("Tailscale-User-Login")
	if b.ApproverLogin != "" {
		if subtle.ConstantTimeCompare([]byte(login), []byte(b.ApproverLogin)) != 1 {
			return ""
		}
		return login
	}
	if login != "" {
		return login
	}
	return "tailnet"
}

func (b *Broker) csrfFor(cookie, token string) string {
	m := hmac.New(sha256.New, b.CSRFKey)
	m.Write([]byte(cookie + "\x00" + token))
	return hex.EncodeToString(m.Sum(nil))
}

const csrfCookie = "__Host-bb_csrf"

func (b *Broker) page(w http.ResponseWriter, code int, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	pageTmpl.Execute(w, data)
}

func (b *Broker) handleConfirm(w http.ResponseWriter, r *http.Request) {
	if b.approver(r) == "" {
		b.Log.Warn("approver rejected", "event", "approval.forbidden", "login", r.Header.Get("Tailscale-User-Login"))
		b.page(w, http.StatusForbidden, pageData{Title: "Not allowed", Note: "This tailnet identity can't approve requests."})
		return
	}
	token := r.PathValue("token")
	req, act, err := b.Store.Peek(token)
	if err != nil {
		b.page(w, http.StatusGone, pageData{Title: "Link expired", Note: "This link has expired or was already used."})
		return
	}
	cookie := randToken(32)
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 300})
	b.Log.Info("approval page viewed", "event", "approval.viewed", "request_id", req.ID, "action", string(act))
	b.page(w, http.StatusOK, pageData{
		Title: actionTitle(act), Req: &req, Action: act, CSRF: b.csrfFor(cookie, token),
		Danger: act == ActDeny || act == ActRevoke,
	})
}

func actionTitle(a Action) string {
	switch a {
	case ActApprove1h:
		return "Approve for 1 hour?"
	case ActApprove8h:
		return "Approve for 8 hours?"
	case ActDeny:
		return "Deny this request?"
	case ActRevoke:
		return "Revoke this elevated token?"
	}
	return ""
}

func (b *Broker) sameOrigin(r *http.Request) bool {
	want, err := url.Parse(b.PublicURL)
	if err != nil {
		return false
	}
	got, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && got.Scheme == want.Scheme && got.Host == want.Host
}

func (b *Broker) handleDecide(w http.ResponseWriter, r *http.Request) {
	approver := b.approver(r)
	if approver == "" {
		b.page(w, http.StatusForbidden, pageData{Title: "Not allowed", Note: "This tailnet identity can't approve requests."})
		return
	}
	token := r.PathValue("token")
	ck, err := r.Cookie(csrfCookie)
	reason := ""
	switch {
	case !b.sameOrigin(r):
		reason = "origin"
	case err != nil:
		reason = "cookie_missing"
	case r.ParseForm() != nil:
		reason = "form"
	case !hmac.Equal([]byte(r.PostForm.Get("csrf")), []byte(b.csrfFor(ck.Value, token))):
		reason = "token_mismatch"
	}
	if reason != "" {
		// The Origin value is logged (it's an origin, not a secret); never the cookie or token.
		b.Log.Warn("csrf check failed", "event", "approval.csrf_failed", "reason", reason, "origin", r.Header.Get("Origin"))
		b.page(w, http.StatusForbidden, pageData{Title: "Request refused", Note: "Open the link from the notification again."})
		return
	}
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	req, act, err := b.Store.Consume(token)
	if err != nil {
		b.Log.Warn("stale approval link", "event", "approval.replayed")
		b.page(w, http.StatusGone, pageData{Title: "Link expired", Note: "This link has expired or was already used."})
		return
	}
	ctx := r.Context()
	switch act {
	case ActDeny:
		b.Log.Info("request denied", "event", "request.denied", "request_id", req.ID, "session", req.Caller.Session, "approver", approver)
		_ = b.Notify.Notify(ctx, Message{Title: "OpenBao elevation denied: " + req.Caller.Session, Body: "Request " + req.ID + " denied.", Priority: 2})
		b.page(w, http.StatusOK, pageData{Title: "Denied", Note: "The agent has been told."})
	case ActRevoke:
		b.Store.DropActive(req.Accessor)
		if err := b.revoke(ctx, req.Accessor, req.Caller, approver); err != nil {
			b.page(w, http.StatusBadGateway, pageData{Title: "Revoke failed", Note: "Check the broker logs."})
			return
		}
		b.page(w, http.StatusOK, pageData{Title: "Revoked", Note: "The elevated token no longer works."})
	default:
		b.approve(w, r, req, act, approver)
	}
}

func (b *Broker) approve(w http.ResponseWriter, r *http.Request, req *Request, act Action, approver string) {
	// Not tied to the browser request: a dropped connection must not leave a
	// token minted in OpenBao that the broker never recorded.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()
	ttl := act.TTL()
	meta := map[string]string{
		"session": req.Caller.Session, "role": req.Caller.Role, "reason": req.Reason,
		"requested_paths": strings.Join(req.Paths, ","), "approver": approver, "request_id": req.ID,
	}
	wrapped, err := b.Bao.CreateWrapped(ctx, b.TokenRole, req.Policy, ttl, b.Store.limits.WrapTTL, meta)
	if err != nil {
		b.Log.Error("token create failed", "event", "token.create_failed", "request_id", req.ID, "error", err.Error())
		b.Store.Fail(req.ID, "broker could not create the token")
		b.page(w, http.StatusBadGateway, pageData{Title: "Approval failed", Note: "OpenBao refused to create the token. Check the broker logs."})
		return
	}
	prev := b.Store.Issue(req.ID, approver, wrapped)
	b.Log.Info("request approved", "event", "request.approved", "request_id", req.ID, "session", req.Caller.Session,
		"role", req.Caller.Role, "approver", approver, "ttl", ttl.String())
	b.Log.Info("token issued", "event", "token.issued", "request_id", req.ID, "session", req.Caller.Session,
		"accessor", wrapped.Accessor, "policy", req.Policy, "ttl", ttl.String())
	if prev != "" {
		_ = b.revoke(ctx, prev, req.Caller, "superseded")
	}
	revokeLink := b.Store.AddRevokeLink(req.ID, ttl)
	_ = b.Notify.Notify(ctx, Message{
		Title:    "OpenBao elevation approved: " + req.Caller.Session,
		Body:     fmt.Sprintf("%s for %s, policy %s. Request %s.", req.Reason, ttl, req.Policy, req.ID),
		Priority: 3, Tags: []string{"unlock"},
		Actions: []ViewAction{{Label: "Revoke", URL: b.PublicURL + "/a/" + revokeLink}},
	})
	b.page(w, http.StatusOK, pageData{Title: "Approved", Note: fmt.Sprintf("Token issued for %s. You can revoke it from the follow-up notification.", ttl)})
}

type pageData struct {
	Title  string
	Note   string
	Req    *Request
	Action Action
	CSRF   string
	Danger bool
}

var pageTmpl = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>bao-broker</title><link rel="stylesheet" href="/style.css"></head>
<body><main>
<h1>{{.Title}}</h1>
{{with .Note}}<p>{{.}}</p>{{end}}
{{with .Req}}
<dl>
<dt>Session</dt><dd>{{.Caller.Session}}</dd>
<dt>Source role</dt><dd>{{.Caller.Role}}</dd>
<dt>Reason</dt><dd>{{.Reason}}</dd>
<dt>Policy granted</dt><dd><code>{{.Policy}}</code>: the token gets this policy's full scope</dd>
<dt>Paths named (informational, not enforced)</dt><dd>{{range .Paths}}<code>{{.}}</code> {{else}}none named{{end}}</dd>
<dt>Asked TTL</dt><dd>{{.RequestedTTL}}</dd>
<dt>Requested at</dt><dd>{{.CreatedAt.UTC.Format "2006-01-02 15:04:05 UTC"}}</dd>
<dt>Request id</dt><dd><code>{{.ID}}</code></dd>
</dl>
{{end}}
{{if .CSRF}}
<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit" class="{{if .Danger}}danger{{else}}go{{end}}">Confirm</button></form>
<p class="small">Only the session name is the agent's own claim; the source role is verified.</p>
{{end}}
</main></body></html>`))

const styleCSS = `:root{--bg:#fff;--fg:#1b1b1b;--muted:#666;--go:#1d6b3a;--danger:#a3261b;--line:#ddd}
@media (prefers-color-scheme:dark){:root{--bg:#141414;--fg:#eee;--muted:#aaa;--go:#3fa465;--danger:#e0574a;--line:#333}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}
main{max-width:34rem;margin:0 auto;padding:1.5rem 16px}
h1{font-size:1.4rem}dl{display:grid;grid-template-columns:auto 1fr;gap:.4rem 1rem;border-top:1px solid var(--line);padding-top:1rem}
dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
button{width:100%;padding:1rem;font-size:1.1rem;border:0;border-radius:.5rem;color:#fff;margin-top:1.5rem}
.go{background:var(--go)}.danger{background:var(--danger)}.small{color:var(--muted);font-size:.85rem}`
