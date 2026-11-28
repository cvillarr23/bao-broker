//go:build integration

// Runs against a real `bao server -dev`. BAO_ADDR and BAO_TOKEN (root) must be
// set. The policies and token role mirror homelab-deployment's
// scripts/openbao-bao-broker-setup.sh; keep the two in sync.
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type root struct {
	t   *testing.T
	bao *Bao
	tok string
}

func (r root) write(path string, body any) map[string]any {
	r.t.Helper()
	var out map[string]any
	if err := r.bao.do(context.Background(), r.tok, http.MethodPost, path, body, nil, &out); err != nil {
		r.t.Fatalf("%s: %v", path, err)
	}
	return out
}

func call(b *Bao, token, method, path string, body any) error {
	return b.do(context.Background(), token, method, path, body, nil, nil)
}

func TestIntegration(t *testing.T) {
	addr, rootTok := os.Getenv("BAO_ADDR"), os.Getenv("BAO_TOKEN")
	if addr == "" || rootTok == "" {
		t.Skip("BAO_ADDR/BAO_TOKEN not set")
	}
	ctx := context.Background()
	raw := &Bao{Addr: addr, HTTP: http.DefaultClient}
	r := root{t, raw, rootTok}

	for _, p := range []string{"bao-broker", "devbox-elevated", "devbox-elevated-e2e"} {
		hcl, err := os.ReadFile("testdata/policies/" + p + ".hcl")
		if err != nil {
			t.Fatal(err)
		}
		r.write("sys/policies/acl/"+p, map[string]string{"policy": string(hcl)})
	}
	r.write("sys/policies/acl/admin", map[string]string{"policy": `path "*" { capabilities = ["sudo","create","read","update","delete","list"] }`})
	r.write("auth/token/roles/devbox-elevated", map[string]any{
		"allowed_policies":       "devbox-elevated,devbox-elevated-e2e",
		"disallowed_policies":    "root,admin,bao-broker",
		"orphan":                 true,
		"renewable":              false,
		"token_type":             "service",
		"token_explicit_max_ttl": "8h",
	})
	// Dev mode mounts KV v2 at secret/ already.
	r.write("secret/data/devbox-e2e/probe", map[string]any{"data": map[string]string{"v": "1"}})
	r.write("secret/data/bao-broker/ntfy", map[string]any{"data": map[string]string{"token": "x"}})
	r.write("secret/data/fantasy/db", map[string]any{"data": map[string]string{"pw": "x"}})

	// The broker's own token, as its k8s login would give it (15m TTL).
	out := r.write("auth/token/create", map[string]any{"policies": []string{"bao-broker"}, "ttl": "15m", "no_default_policy": true})
	brokerTok := out["auth"].(map[string]any)["client_token"].(string)
	broker := &Bao{Addr: addr, HTTP: http.DefaultClient, tokens: StaticToken(brokerTok)}

	t.Run("broker cannot mint privileged tokens", func(t *testing.T) {
		for _, pol := range []string{"admin", "root", "bao-broker", "default-plus"} {
			if _, err := broker.CreateWrapped(ctx, "devbox-elevated", pol, time.Hour, time.Minute, nil); err == nil {
				t.Errorf("minted %s", pol)
			}
		}
		if err := call(broker, brokerTok, http.MethodPost, "auth/token/create", map[string]any{"policies": []string{"devbox-elevated"}}); !errors.Is(err, ErrForbidden) {
			t.Errorf("plain token create: %v", err)
		}
		for _, p := range []string{"sys/policies/acl/x", "auth/token/roles/devbox-elevated", "secret/data/fantasy/db"} {
			if err := call(broker, brokerTok, http.MethodPost, p, map[string]any{"policy": "", "data": map[string]string{}}); !errors.Is(err, ErrForbidden) {
				t.Errorf("broker wrote %s: %v", p, err)
			}
		}
		// The token role clamps TTL to 8h even if asked for more.
		w, err := broker.CreateWrapped(ctx, "devbox-elevated", "devbox-elevated", 24*time.Hour, time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		}
		tok := unwrap(t, raw, w.WrapToken)
		var look struct {
			Data struct {
				TTL int `json:"ttl"`
			} `json:"data"`
		}
		raw.do(ctx, tok, http.MethodGet, "auth/token/lookup-self", nil, nil, &look)
		if look.Data.TTL > 8*3600 {
			t.Errorf("ttl %d above 8h", look.Data.TTL)
		}
	})

	t.Run("elevated token scope", func(t *testing.T) {
		w, err := broker.CreateWrapped(ctx, "devbox-elevated", "devbox-elevated", time.Hour, 2*time.Minute,
			map[string]string{"session": "it", "approver": "test"})
		if err != nil {
			t.Fatal(err)
		}
		if w.Accessor == "" || w.Accessor == w.WrapToken {
			t.Fatal("bad wrap info")
		}
		tok := unwrap(t, raw, w.WrapToken)
		if err := call(raw, w.WrapToken, http.MethodPost, "sys/wrapping/unwrap", nil); err == nil {
			t.Error("second unwrap succeeded")
		}
		var look struct {
			Data struct {
				Accessor  string            `json:"accessor"`
				Renewable bool              `json:"renewable"`
				Orphan    bool              `json:"orphan"`
				Meta      map[string]string `json:"meta"`
			} `json:"data"`
		}
		if err := raw.do(ctx, tok, http.MethodGet, "auth/token/lookup-self", nil, nil, &look); err != nil {
			t.Fatal(err)
		}
		if look.Data.Accessor != w.Accessor || look.Data.Renewable || !look.Data.Orphan || look.Data.Meta["session"] != "it" {
			t.Errorf("lookup: %+v", look.Data)
		}
		if err := call(raw, tok, http.MethodPost, "auth/token/renew-self", map[string]string{"increment": "8h"}); err == nil {
			t.Error("renew-self succeeded on a non-renewable token")
		}
		if err := call(raw, tok, http.MethodGet, "secret/data/fantasy/db", nil); err != nil {
			t.Errorf("read secret/fantasy: %v", err)
		}
		if err := call(raw, tok, http.MethodPost, "secret/data/fantasy/new", map[string]any{"data": map[string]string{"a": "b"}}); err != nil {
			t.Errorf("write secret/fantasy: %v", err)
		}
		for _, p := range []string{"sys/policies/acl/devbox-elevated", "sys/mounts", "sys/auth", "secret/data/bao-broker/ntfy"} {
			if err := call(raw, tok, http.MethodGet, p, nil); !errors.Is(err, ErrForbidden) {
				t.Errorf("GET %s: %v", p, err)
			}
		}
		for _, p := range []string{"sys/policies/acl/evil", "auth/token/create", "auth/token/create/devbox-elevated", "sys/mounts/evil"} {
			if err := call(raw, tok, http.MethodPost, p, map[string]any{"policy": "x", "type": "kv"}); !errors.Is(err, ErrForbidden) {
				t.Errorf("POST %s: %v", p, err)
			}
		}
		if err := broker.RevokeAccessor(ctx, w.Accessor); err != nil {
			t.Fatal(err)
		}
		if err := call(raw, tok, http.MethodGet, "secret/data/fantasy/db", nil); err == nil {
			t.Error("token still works after revoke")
		}
	})

	t.Run("e2e policy is confined", func(t *testing.T) {
		w, err := broker.CreateWrapped(ctx, "devbox-elevated", "devbox-elevated-e2e", time.Hour, time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		}
		tok := unwrap(t, raw, w.WrapToken)
		if err := call(raw, tok, http.MethodGet, "secret/data/devbox-e2e/probe", nil); err != nil {
			t.Errorf("e2e read: %v", err)
		}
		if err := call(raw, tok, http.MethodGet, "secret/data/fantasy/db", nil); !errors.Is(err, ErrForbidden) {
			t.Errorf("e2e token read fantasy: %v", err)
		}
	})

	t.Run("expired wrap fails", func(t *testing.T) {
		w, err := broker.CreateWrapped(ctx, "devbox-elevated", "devbox-elevated-e2e", time.Hour, time.Second, nil)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		if err := call(raw, w.WrapToken, http.MethodPost, "sys/wrapping/unwrap", nil); err == nil {
			t.Error("unwrapped an expired wrap")
		}
	})

	t.Run("lookup-self identity", func(t *testing.T) {
		// A baseline token as the #161 Kubernetes login issues it: default
		// policy (so lookup-self works) plus the baseline, with k8s-auth meta.
		out := r.write("auth/token/create", map[string]any{"policies": []string{"devbox-elevated-e2e"}, "ttl": "1h",
			"meta": map[string]string{"role": "devbox-dev", "service_account_namespace": "devbox-dev", "service_account_name": "devbox-bao"}})
		baseline := out["auth"].(map[string]any)["client_token"].(string)
		id, err := raw.LookupSelf(ctx, baseline)
		if err != nil || id.Role != "devbox-dev" || id.SANamespace != "devbox-dev" || id.TTL <= 0 ||
			!strings.Contains(strings.Join(id.Policies, ","), "devbox-elevated-e2e") {
			t.Fatal(id, err)
		}
		if _, err := raw.LookupSelf(ctx, "not-a-token"); !errors.Is(err, ErrForbidden) {
			t.Errorf("bogus token: %v", err)
		}
	})
}

func unwrap(t *testing.T, b *Bao, wrap string) string {
	t.Helper()
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := b.do(context.Background(), wrap, http.MethodPost, "sys/wrapping/unwrap", nil, nil, &out); err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	return out.Auth.ClientToken
}
