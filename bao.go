package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Bao is the small slice of the OpenBao HTTP API the broker uses. It talks to
// OpenBao directly instead of pulling in the full client library.
type Bao struct {
	Addr   string
	HTTP   *http.Client
	tokens TokenSource
}

// TokenSource hands out the broker's own OpenBao token.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// StaticToken is used by the integration tests only.
type StaticToken string

func (s StaticToken) Token(context.Context) (string, error) { return string(s), nil }

// KubeLogin logs in with the broker's projected ServiceAccount token through
// the Kubernetes auth method and re-logs in shortly before the lease ends.
type KubeLogin struct {
	Bao       *Bao
	Mount     string // e.g. "kubernetes"
	Role      string // e.g. "bao-broker"
	TokenFile string

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (k *KubeLogin) Token(ctx context.Context) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.token != "" && time.Until(k.expires) > time.Minute {
		return k.token, nil
	}
	jwt, err := os.ReadFile(k.TokenFile)
	if err != nil {
		return "", fmt.Errorf("read service account token: %w", err)
	}
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	body := map[string]string{"role": k.Role, "jwt": strings.TrimSpace(string(jwt))}
	if err := k.Bao.do(ctx, "", http.MethodPost, "auth/"+k.Mount+"/login", body, nil, &out); err != nil {
		return "", fmt.Errorf("kubernetes login: %w", err)
	}
	if out.Auth.ClientToken == "" {
		return "", errors.New("kubernetes login: empty token")
	}
	k.token = out.Auth.ClientToken
	k.expires = time.Now().Add(time.Duration(out.Auth.LeaseDuration) * time.Second)
	return k.token, nil
}

// Identity is what the broker trusts about a caller, taken from a lookup-self
// done with the caller's own baseline token.
type Identity struct {
	Role        string
	SANamespace string
	SAName      string
	Policies    []string
	TTL         time.Duration
}

var ErrForbidden = errors.New("permission denied")

// LookupSelf looks up callerToken using callerToken itself, so the broker
// needs no lookup privilege of its own. The token is not stored.
func (b *Bao) LookupSelf(ctx context.Context, callerToken string) (*Identity, error) {
	var out struct {
		Data struct {
			Meta     map[string]string `json:"meta"`
			Policies []string          `json:"policies"`
			TTL      int               `json:"ttl"`
		} `json:"data"`
	}
	if err := b.do(ctx, callerToken, http.MethodGet, "auth/token/lookup-self", nil, nil, &out); err != nil {
		return nil, err
	}
	return &Identity{
		Role:        out.Data.Meta["role"],
		SANamespace: out.Data.Meta["service_account_namespace"],
		SAName:      out.Data.Meta["service_account_name"],
		Policies:    out.Data.Policies,
		TTL:         time.Duration(out.Data.TTL) * time.Second,
	}, nil
}

// Wrapped is a response-wrapped token. The broker never sees the token itself,
// only the single-use wrapping token and the wrapped token's accessor.
type Wrapped struct {
	WrapToken string
	Accessor  string
}

// CreateWrapped mints a token from the devbox-elevated token role and asks
// OpenBao to response-wrap it.
func (b *Bao) CreateWrapped(ctx context.Context, tokenRole, policy string, ttl, wrapTTL time.Duration, meta map[string]string) (*Wrapped, error) {
	tok, err := b.tokens.Token(ctx)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"policies":         []string{policy},
		"ttl":              ttl.String(),
		"explicit_max_ttl": ttl.String(),
		"renewable":        false,
		"meta":             meta,
		"display_name":     "devbox-elevated",
	}
	hdr := http.Header{"X-Vault-Wrap-Ttl": {fmt.Sprintf("%ds", int(wrapTTL.Seconds()))}}
	var out struct {
		WrapInfo *struct {
			Token           string `json:"token"`
			WrappedAccessor string `json:"wrapped_accessor"`
		} `json:"wrap_info"`
	}
	if err := b.do(ctx, tok, http.MethodPost, "auth/token/create/"+tokenRole, body, hdr, &out); err != nil {
		return nil, err
	}
	if out.WrapInfo == nil || out.WrapInfo.Token == "" {
		return nil, errors.New("token create returned no wrap_info")
	}
	return &Wrapped{WrapToken: out.WrapInfo.Token, Accessor: out.WrapInfo.WrappedAccessor}, nil
}

func (b *Bao) RevokeAccessor(ctx context.Context, accessor string) error {
	tok, err := b.tokens.Token(ctx)
	if err != nil {
		return err
	}
	return b.do(ctx, tok, http.MethodPost, "auth/token/revoke-accessor", map[string]string{"accessor": accessor}, nil, nil)
}

func (b *Bao) do(ctx context.Context, token, method, path string, body any, hdr http.Header, out any) error {
	var rd io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(b.Addr, "/")+"/v1/"+path, rd)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return ErrForbidden
	}
	if resp.StatusCode >= 300 {
		// OpenBao error bodies carry messages, never secrets.
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("openbao %s %s: %d %s", method, path, resp.StatusCode, strings.Join(e.Errors, "; "))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}
