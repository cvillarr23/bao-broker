package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBao serves lookup-self for known baseline tokens and records token
// creates/revokes.
type fakeBao struct {
	mu       sync.Mutex
	tokens   map[string]map[string]any // baseline token -> lookup data
	created  []map[string]any
	wrapTTL  []string
	revoked  []string
	failNext bool
}

func (f *fakeBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok := r.Header.Get("X-Vault-Token")
	switch r.URL.Path {
	case "/v1/auth/token/lookup-self":
		d, ok := f.tokens[tok]
		if !ok {
			w.WriteHeader(403)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": d})
	case "/v1/auth/token/create/devbox-elevated":
		if tok != "broker-token" {
			w.WriteHeader(403)
			return
		}
		if f.failNext {
			f.failNext = false
			w.WriteHeader(500)
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.created = append(f.created, body)
		f.wrapTTL = append(f.wrapTTL, r.Header.Get("X-Vault-Wrap-TTL"))
		n := len(f.created)
		json.NewEncoder(w).Encode(map[string]any{"wrap_info": map[string]any{
			"token": "wrap-" + string(rune('a'+n-1)), "wrapped_accessor": "acc-" + string(rune('a'+n-1)),
		}})
	case "/v1/auth/token/revoke-accessor":
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		f.revoked = append(f.revoked, body["accessor"])
		w.WriteHeader(204)
	default:
		w.WriteHeader(404)
	}
}

type fakeNotify struct {
	mu   sync.Mutex
	msgs []Message
	fail bool
}

func (f *fakeNotify) Notify(_ context.Context, m Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return io.ErrUnexpectedEOF
	}
	f.msgs = append(f.msgs, m)
	return nil
}

func (f *fakeNotify) last() Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.msgs[len(f.msgs)-1]
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type harness struct {
	t      *testing.T
	b      *Broker
	bao    *fakeBao
	notify *fakeNotify
	clock  *clock
	logs   *bytes.Buffer
	api    *httptest.Server
	ui     http.Handler
}

const publicURL = "https://bao-broker.example.ts.net"

func newHarness(t *testing.T) *harness {
	fb := &fakeBao{tokens: map[string]map[string]any{
		"baseline-trial": {"policies": []string{"default", "devbox-trial-baseline"}, "ttl": 3000,
			"meta": map[string]string{"role": "devbox-trial", "service_account_namespace": "devbox-trial", "service_account_name": "devbox-bao"}},
		"baseline-dev": {"policies": []string{"default", "devbox-dev-baseline"}, "ttl": 3000,
			"meta": map[string]string{"role": "devbox-dev", "service_account_namespace": "devbox-dev", "service_account_name": "devbox-bao"}},
		// Right role name, but from a different namespace.
		"spoofed-ns": {"policies": []string{"devbox-trial-baseline"}, "ttl": 3000,
			"meta": map[string]string{"role": "devbox-trial", "service_account_namespace": "default", "service_account_name": "devbox-bao"}},
		"eso": {"policies": []string{"eso-reader"}, "ttl": 3000,
			"meta": map[string]string{"role": "eso", "service_account_namespace": "external-secrets", "service_account_name": "external-secrets"}},
	}}
	baoSrv := httptest.NewServer(fb)
	t.Cleanup(baoSrv.Close)
	ck := &clock{t: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
	logs := &bytes.Buffer{}
	fn := &fakeNotify{}
	b := &Broker{
		Bao:       &Bao{Addr: baoSrv.URL, HTTP: baoSrv.Client(), tokens: StaticToken("broker-token")},
		Store:     NewStore(Limits{PerSessionPerHour: 3, GlobalPerHour: 10, ApprovalWindow: 2 * time.Minute, WrapTTL: 2 * time.Minute}, ck.now),
		Notify:    fn,
		Log:       slog.New(slog.NewJSONHandler(logs, nil)),
		TokenRole: "devbox-elevated",
		Roles: []RoleConfig{
			{"devbox-trial", "devbox-trial", "devbox-bao", "devbox-trial-baseline", "devbox-elevated"},
			{"devbox-dev", "devbox-dev", "devbox-bao", "devbox-dev-baseline", "devbox-elevated-e2e"},
		},
		PublicURL: publicURL, CSRFKey: []byte("k"), MaxTTL: 8 * time.Hour,
	}
	api := httptest.NewServer(b.APIHandler())
	t.Cleanup(api.Close)
	return &harness{t: t, b: b, bao: fb, notify: fn, clock: ck, logs: logs, api: api, ui: b.ApprovalHandler()}
}

func (h *harness) call(method, path, token, session, body string) (int, map[string]any) {
	req, _ := http.NewRequest(method, h.api.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if session != "" {
		req.Header.Set("X-Devbox-Session", session)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (h *harness) create(token, session string) string {
	code, out := h.call("POST", "/v1/requests", token, session, `{"reason":"rotate fantasy db creds","paths":["secret/fantasy/*"],"ttl":"1h"}`)
	if code != 201 {
		h.t.Fatalf("create: %d %v", code, out)
	}
	return out["id"].(string)
}

func linkToken(t *testing.T, m Message, label string) string {
	for _, a := range m.Actions {
		if a.Label == label {
			return strings.TrimPrefix(a.URL, publicURL+"/a/")
		}
	}
	t.Fatalf("no %q action in %+v", label, m)
	return ""
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)

// confirm GETs the confirm page and returns the cookie and form nonce.
func (h *harness) confirm(token string, hdr map[string]string) (int, *http.Cookie, string, string) {
	r := httptest.NewRequest("GET", "/a/"+token, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ui.ServeHTTP(w, r)
	var ck *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == csrfCookie {
			ck = c
		}
	}
	nonce := ""
	if m := csrfRe.FindStringSubmatch(w.Body.String()); m != nil {
		nonce = m[1]
	}
	return w.Code, ck, nonce, w.Body.String()
}

func (h *harness) decide(token string, ck *http.Cookie, nonce, origin string, hdr map[string]string) (int, string) {
	r := httptest.NewRequest("POST", "/a/"+token, strings.NewReader(url.Values{"csrf": {nonce}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if ck != nil {
		r.AddCookie(ck)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ui.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func (h *harness) approve(label string) {
	tok := linkToken(h.t, h.notify.msgs[0], label)
	_, ck, nonce, _ := h.confirm(tok, nil)
	if code, body := h.decide(tok, ck, nonce, publicURL, nil); code != 200 {
		h.t.Fatalf("decide: %d %s", code, body)
	}
}

func TestApproveDeliversWrappedTokenOnce(t *testing.T) {
	h := newHarness(t)
	id := h.create("baseline-trial", "s1")
	m := h.notify.last()
	if len(m.Actions) != 3 || !strings.Contains(m.Body, "rotate fantasy db creds") {
		t.Fatalf("bad push: %+v", m)
	}
	h.approve("Approve 8h")

	if got := h.bao.created[0]; got["ttl"] != "8h0m0s" || got["policies"].([]any)[0] != "devbox-elevated" || got["renewable"] != false {
		t.Fatalf("create body: %v", got)
	}
	if meta := h.bao.created[0]["meta"].(map[string]any); meta["session"] != "s1" || meta["approver"] != "tailnet" {
		t.Fatalf("meta: %v", meta)
	}
	if h.bao.wrapTTL[0] != "120s" {
		t.Fatalf("wrap ttl %q", h.bao.wrapTTL[0])
	}
	_, res := h.call("GET", "/v1/requests/"+id+"/wait", "baseline-trial", "s1", "")
	if res["status"] != "approved" || res["wrap_token"] != "wrap-a" || res["ttl"] != "8h0m0s" {
		t.Fatalf("wait: %v", res)
	}
	_, res = h.call("GET", "/v1/requests/"+id+"/wait", "baseline-trial", "s1", "")
	if res["wrap_token"] != nil {
		t.Fatalf("second collect got a wrap token: %v", res)
	}
	if !strings.Contains(h.notify.last().Title, "approved") || h.notify.last().Actions[0].Label != "Revoke" {
		t.Fatalf("summary: %+v", h.notify.last())
	}
}

func TestDevRoleGetsE2EPolicy(t *testing.T) {
	h := newHarness(t)
	h.create("baseline-dev", "e2e")
	h.approve("Approve 1h")
	if p := h.bao.created[0]["policies"].([]any)[0]; p != "devbox-elevated-e2e" {
		t.Fatalf("policy %v", p)
	}
}

func TestOtherSessionCannotCollect(t *testing.T) {
	h := newHarness(t)
	id := h.create("baseline-trial", "s1")
	h.approve("Approve 1h")
	if code, _ := h.call("GET", "/v1/requests/"+id+"/wait", "baseline-trial", "s2", ""); code != 404 {
		t.Fatalf("other session: %d", code)
	}
	if code, _ := h.call("GET", "/v1/requests/"+id+"/wait", "baseline-dev", "s1", ""); code != 404 {
		t.Fatalf("other role: %d", code)
	}
}

func TestAuthRejections(t *testing.T) {
	h := newHarness(t)
	body := `{"reason":"x"}`
	for name, c := range map[string][2]string{
		"no token":        {"", "s1"},
		"unknown token":   {"nope", "s1"},
		"wrong ns":        {"spoofed-ns", "s1"},
		"other role":      {"eso", "s1"},
		"bad session":     {"baseline-trial", "../etc"},
		"missing session": {"baseline-trial", ""},
	} {
		if code, _ := h.call("POST", "/v1/requests", c[0], c[1], body); code != 401 {
			t.Errorf("%s: got %d", name, code)
		}
	}
	if len(h.notify.msgs) != 0 {
		t.Fatal("rejected callers must not notify")
	}
}

func TestInputValidation(t *testing.T) {
	h := newHarness(t)
	for _, body := range []string{`{"reason":""}`, `{"reason":"x","ttl":"9h"}`, `{"reason":"x","paths":["sys/policy/*"]}`, `{"reason":"x","ttl":"-1h"}`} {
		if code, _ := h.call("POST", "/v1/requests", "baseline-trial", "s1", body); code != 400 {
			t.Errorf("%s: got %d", body, code)
		}
	}
}

func TestReplayAndSiblingLinksFail(t *testing.T) {
	h := newHarness(t)
	h.create("baseline-trial", "s1")
	m := h.notify.msgs[0]
	tok := linkToken(t, m, "Approve 1h")
	_, ck, nonce, _ := h.confirm(tok, nil)
	if code, _ := h.decide(tok, ck, nonce, publicURL, nil); code != 200 {
		t.Fatal("first approve failed")
	}
	if code, _ := h.decide(tok, ck, nonce, publicURL, nil); code != 410 {
		t.Fatalf("replay: %d", code)
	}
	for _, l := range []string{"Approve 1h", "Approve 8h", "Deny"} {
		if code, _, _, _ := h.confirm(linkToken(t, m, l), nil); code != 410 {
			t.Fatalf("%s after decision: %d", l, code)
		}
	}
	if len(h.bao.created) != 1 {
		t.Fatalf("created %d tokens", len(h.bao.created))
	}
}

func TestConcurrentDecisionsOnlyOneWins(t *testing.T) {
	h := newHarness(t)
	h.create("baseline-trial", "s1")
	m := h.notify.msgs[0]
	type prepared struct {
		tok   string
		ck    *http.Cookie
		nonce string
	}
	var ps []prepared
	for _, l := range []string{"Approve 1h", "Approve 8h", "Deny"} {
		tok := linkToken(t, m, l)
		_, ck, nonce, _ := h.confirm(tok, nil)
		ps = append(ps, prepared{tok, ck, nonce}, prepared{tok, ck, nonce})
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for _, p := range ps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, _ := h.decide(p.tok, p.ck, p.nonce, publicURL, nil); code == 200 {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 || len(h.bao.created) > 1 {
		t.Fatalf("wins=%d created=%d", wins, len(h.bao.created))
	}
}

func TestLinksExpireAfterWindow(t *testing.T) {
	h := newHarness(t)
	id := h.create("baseline-trial", "s1")
	tok := linkToken(t, h.notify.msgs[0], "Approve 1h")
	_, ck, nonce, _ := h.confirm(tok, nil)
	h.clock.add(2*time.Minute + time.Second)
	if code, _ := h.decide(tok, ck, nonce, publicURL, nil); code != 410 {
		t.Fatalf("expired link: %d", code)
	}
	h.b.Sweep(context.Background())
	_, res := h.call("GET", "/v1/requests/"+id+"/wait", "baseline-trial", "s1", "")
	if res["status"] != "expired" {
		t.Fatalf("status %v", res)
	}
	if !strings.Contains(h.notify.last().Title, "expired") {
		t.Fatal("no expiry summary")
	}
}

func TestWrapNotDeliveredAfterWrapTTL(t *testing.T) {
	h := newHarness(t)
	id := h.create("baseline-trial", "s1")
	h.approve("Approve 1h")
	h.clock.add(2*time.Minute + time.Second)
	_, res := h.call("GET", "/v1/requests/"+id+"/wait", "baseline-trial", "s1", "")
	if res["wrap_token"] != nil || res["error"] == nil {
		t.Fatalf("late collect: %v", res)
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	h := newHarness(t)
	h.create("baseline-trial", "s1")
	tok := linkToken(t, h.notify.msgs[0], "Approve 1h")
	_, ck, nonce, _ := h.confirm(tok, nil)
	other := &http.Cookie{Name: csrfCookie, Value: "attacker"}
	cases := map[string]func() int{
		"no origin":    func() int { c, _ := h.decide(tok, ck, nonce, "", nil); return c },
		"cross origin": func() int { c, _ := h.decide(tok, ck, nonce, "https://evil.example", nil); return c },
		"no cookie":    func() int { c, _ := h.decide(tok, nil, nonce, publicURL, nil); return c },
		"wrong cookie": func() int { c, _ := h.decide(tok, other, nonce, publicURL, nil); return c },
		"no nonce":     func() int { c, _ := h.decide(tok, ck, "", publicURL, nil); return c },
	}
	for name, f := range cases {
		if code := f(); code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// None of those consumed the link.
	if code, _ := h.decide(tok, ck, nonce, publicURL, nil); code != 200 {
		t.Fatalf("valid decide after refusals: %d", code)
	}
}

func TestApproverLoginEnforced(t *testing.T) {
	h := newHarness(t)
	h.b.ApproverLogin = "owner@example.com"
	h.create("baseline-trial", "s1")
	tok := linkToken(t, h.notify.msgs[0], "Approve 1h")
	if code, _, _, _ := h.confirm(tok, map[string]string{"Tailscale-User-Login": "someone@example.com"}); code != 403 {
		t.Fatalf("wrong login confirm: %d", code)
	}
	if code, _, _, _ := h.confirm(tok, nil); code != 403 {
		t.Fatalf("no login confirm: %d", code)
	}
	own := map[string]string{"Tailscale-User-Login": "owner@example.com"}
	_, ck, nonce, _ := h.confirm(tok, own)
	if code, _ := h.decide(tok, ck, nonce, publicURL, map[string]string{"Tailscale-User-Login": "someone@example.com"}); code != 403 {
		t.Fatalf("wrong login decide: %d", code)
	}
	if code, _ := h.decide(tok, ck, nonce, publicURL, own); code != 200 {
		t.Fatalf("owner decide: %d", code)
	}
	if h.bao.created[0]["meta"].(map[string]any)["approver"] != "owner@example.com" {
		t.Fatal("approver not recorded")
	}
}

func TestDeny(t *testing.T) {
	h := newHarness(t)
	id := h.create("baseline-trial", "s1")
	h.approve("Deny")
	_, res := h.call("GET", "/v1/requests/"+id+"/wait", "baseline-trial", "s1", "")
	if res["status"] != "denied" || len(h.bao.created) != 0 {
		t.Fatalf("deny: %v created=%d", res, len(h.bao.created))
	}
}

func TestOnePendingAndRateLimits(t *testing.T) {
	h := newHarness(t)
	h.create("baseline-trial", "s1")
	if code, _ := h.call("POST", "/v1/requests", "baseline-trial", "s1", `{"reason":"again"}`); code != 409 {
		t.Fatalf("second pending: %d", code)
	}
	h.approve("Deny")
	h.create("baseline-trial", "s1")
	h.clock.add(3 * time.Minute)
	h.b.Sweep(context.Background())
	h.create("baseline-trial", "s1")
	h.clock.add(3 * time.Minute)
	h.b.Sweep(context.Background())
	if code, _ := h.call("POST", "/v1/requests", "baseline-trial", "s1", `{"reason":"fourth"}`); code != 429 {
		t.Fatalf("per-session limit: %d", code)
	}
	h.clock.add(time.Hour)
	h.create("baseline-trial", "s1")
}

func TestGlobalRateLimit(t *testing.T) {
	h := newHarness(t)
	for i := range 10 {
		h.create("baseline-trial", "s"+string(rune('a'+i)))
	}
	if code, _ := h.call("POST", "/v1/requests", "baseline-trial", "zz", `{"reason":"x"}`); code != 429 {
		t.Fatalf("global limit: %d", code)
	}
}

func TestRevokeSelfAndSupersede(t *testing.T) {
	h := newHarness(t)
	h.create("baseline-trial", "s1")
	h.approve("Approve 1h")
	// A second approval for the same session revokes the first token.
	h.notify.msgs = nil
	h.create("baseline-trial", "s1")
	h.approve("Approve 1h")
	if len(h.bao.revoked) != 1 || h.bao.revoked[0] != "acc-a" {
		t.Fatalf("supersede revoked %v", h.bao.revoked)
	}
	if code, res := h.call("POST", "/v1/sessions/self/revoke", "baseline-trial", "s1", ""); code != 200 || res["status"] != "revoked" {
		t.Fatalf("self revoke: %d %v", code, res)
	}
	if h.bao.revoked[1] != "acc-b" {
		t.Fatalf("revoked %v", h.bao.revoked)
	}
	if _, res := h.call("POST", "/v1/sessions/self/revoke", "baseline-trial", "s1", ""); res["status"] != "nothing to revoke" {
		t.Fatalf("second revoke: %v", res)
	}
}

func TestRevokeLinkFromSummary(t *testing.T) {
	h := newHarness(t)
	h.create("baseline-trial", "s1")
	h.approve("Approve 1h")
	tok := linkToken(t, h.notify.last(), "Revoke")
	_, ck, nonce, _ := h.confirm(tok, nil)
	if code, _ := h.decide(tok, ck, nonce, publicURL, nil); code != 200 {
		t.Fatalf("revoke link: %d", code)
	}
	if code, _ := h.decide(tok, ck, nonce, publicURL, nil); code != 410 {
		t.Fatalf("revoke replay: %d", code)
	}
	if len(h.bao.revoked) != 1 || h.bao.revoked[0] != "acc-a" {
		t.Fatalf("revoked %v", h.bao.revoked)
	}
}

func TestCreateFailureAndNotifyFailure(t *testing.T) {
	h := newHarness(t)
	id := h.create("baseline-trial", "s1")
	h.bao.failNext = true
	tok := linkToken(t, h.notify.msgs[0], "Approve 1h")
	_, ck, nonce, _ := h.confirm(tok, nil)
	if code, _ := h.decide(tok, ck, nonce, publicURL, nil); code != 502 {
		t.Fatalf("create failure: %d", code)
	}
	_, res := h.call("GET", "/v1/requests/"+id+"/wait", "baseline-trial", "s1", "")
	if res["status"] != "failed" {
		t.Fatalf("status %v", res)
	}
	h.notify.fail = true
	if code, _ := h.call("POST", "/v1/requests", "baseline-trial", "s2", `{"reason":"x"}`); code != 502 {
		t.Fatalf("notify failure: %d", code)
	}
	// The failed request must not block the session.
	h.notify.fail = false
	h.create("baseline-trial", "s2")
}

func TestConfirmPageEscapesAndHeaders(t *testing.T) {
	h := newHarness(t)
	code, out := h.call("POST", "/v1/requests", "baseline-trial", "s1", `{"reason":"<script>alert(1)</script>\u0007bell"}`)
	if code != 201 {
		t.Fatal(out)
	}
	tok := linkToken(t, h.notify.msgs[0], "Approve 1h")
	r := httptest.NewRequest("GET", "/a/"+tok, nil)
	w := httptest.NewRecorder()
	h.ui.ServeHTTP(w, r)
	body := w.Body.String()
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("reason not escaped")
	}
	for k, want := range map[string]string{"X-Frame-Options": "DENY", "Cache-Control": "no-store"} {
		if w.Header().Get(k) != want {
			t.Errorf("%s=%q", k, w.Header().Get(k))
		}
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("csp")
	}
	ck := w.Result().Cookies()[0]
	if !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie flags: %+v", ck)
	}
	// Peeking twice must not consume the link.
	if code, _, _, _ := h.confirm(tok, nil); code != 200 {
		t.Fatal("second view consumed the link")
	}
}

// No token material may ever reach the logs.
func TestLogsCarryNoSecrets(t *testing.T) {
	h := newHarness(t)
	id := h.create("baseline-trial", "s1")
	var links []string
	for _, a := range h.notify.msgs[0].Actions {
		links = append(links, strings.TrimPrefix(a.URL, publicURL+"/a/"))
	}
	h.approve("Approve 1h")
	h.call("GET", "/v1/requests/"+id+"/wait", "baseline-trial", "s1", "")
	h.call("POST", "/v1/requests", "nope", "s1", `{}`)
	logs := h.logs.String()
	for _, secret := range append(links, "baseline-trial", "broker-token", "wrap-a") {
		if strings.Contains(logs, secret) {
			t.Fatalf("log contains %q", secret)
		}
	}
	for _, ev := range []string{"request.created", "notify.sent", "approval.viewed", "request.approved", "token.issued", "token.delivered", "auth.rejected"} {
		if !strings.Contains(logs, `"event":"`+ev+`"`) {
			t.Errorf("missing event %s", ev)
		}
	}
	if !strings.Contains(logs, `"accessor":"acc-a"`) {
		t.Error("accessor not logged")
	}
}

func TestParseRoles(t *testing.T) {
	r, err := parseRoles("devbox-trial:devbox-trial:devbox-bao:devbox-trial-baseline:devbox-elevated, devbox-dev:devbox-dev:devbox-bao:devbox-dev-baseline:devbox-elevated-e2e")
	if err != nil || len(r) != 2 || r[1].Elevated != "devbox-elevated-e2e" {
		t.Fatal(r, err)
	}
	for _, bad := range []string{"", "a:b:c:d", "a:b::d:e"} {
		if _, err := parseRoles(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Under Referrer-Policy: no-referrer, browsers send `Origin: null` on form POSTs
// (Fetch spec), which made sameOrigin reject every real approval. The policy must
// keep the Origin for same-origin requests.
func TestReferrerPolicyKeepsSameOrigin(t *testing.T) {
	h := newHarness(t)
	rec := httptest.NewRecorder()
	h.ui.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/style.css", nil))
	if got := rec.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("Referrer-Policy = %q, want same-origin", got)
	}
}

func TestOriginNullIsRefusedWithReason(t *testing.T) {
	h := newHarness(t)
	h.create("baseline-trial", "s1")
	tok := linkToken(t, h.notify.msgs[0], "Approve 1h")
	_, ck, nonce, _ := h.confirm(tok, nil)
	if code, _ := h.decide(tok, ck, nonce, "null", nil); code != http.StatusForbidden {
		t.Fatalf("Origin null: code %d, want 403", code)
	}
	if !strings.Contains(h.logs.String(), `"reason":"origin"`) {
		t.Fatalf("csrf failure should log reason=origin; logs: %s", h.logs.String())
	}
}
