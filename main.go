// bao-broker hands out short-lived, ntfy-approved OpenBao tokens to devbox
// sessions. See README.md for the flow and the threat model.
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func must(k string) string {
	v := os.Getenv(k)
	if v == "" {
		fmt.Fprintf(os.Stderr, "missing required env %s\n", k)
		os.Exit(2)
	}
	return v
}

// parseRoles reads BROKER_ROLES:
// "role:namespace:serviceaccount:baseline-policy:elevated-policy,..."
func parseRoles(s string) ([]RoleConfig, error) {
	var out []RoleConfig
	for _, item := range strings.Split(s, ",") {
		f := strings.Split(strings.TrimSpace(item), ":")
		if len(f) != 5 {
			return nil, fmt.Errorf("bad BROKER_ROLES entry %q", item)
		}
		for _, x := range f {
			if x == "" {
				return nil, fmt.Errorf("bad BROKER_ROLES entry %q", item)
			}
		}
		out = append(out, RoleConfig{Role: f[0], Namespace: f[1], ServiceAccount: f[2], Baseline: f[3], Elevated: f[4]})
	}
	return out, nil
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{})).With("logger", "bao-broker")
	roles, err := parseRoles(must("BROKER_ROLES"))
	if err != nil {
		log.Error(err.Error())
		os.Exit(2)
	}
	httpc := &http.Client{Timeout: 15 * time.Second}
	bao := &Bao{Addr: env("BAO_ADDR", "http://openbao.openbao.svc:8200"), HTTP: httpc}
	bao.tokens = &KubeLogin{
		Bao: bao, Mount: env("BAO_K8S_MOUNT", "kubernetes"), Role: env("BAO_ROLE", "bao-broker"),
		TokenFile: env("BAO_SA_TOKEN_FILE", "/var/run/secrets/openbao/token"),
	}
	key := make([]byte, 32)
	rand.Read(key)
	b := &Broker{
		Bao: bao,
		Store: NewStore(Limits{
			PerSessionPerHour: 3, GlobalPerHour: 10,
			ApprovalWindow: 2 * time.Minute, WrapTTL: 2 * time.Minute,
		}, nil),
		Notify:        &Ntfy{URL: must("NTFY_URL"), Topic: must("NTFY_TOPIC"), Token: os.Getenv("NTFY_TOKEN"), HTTP: httpc},
		Log:           log,
		Roles:         roles,
		TokenRole:     env("BAO_TOKEN_ROLE", "devbox-elevated"),
		PublicURL:     strings.TrimRight(must("PUBLIC_URL"), "/"),
		ApproverLogin: os.Getenv("APPROVER_LOGIN"),
		CSRFKey:       key,
		MaxTTL:        8 * time.Hour,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				b.Sweep(ctx)
			}
		}
	}()

	api := &http.Server{Addr: env("API_ADDR", ":8080"), Handler: b.APIHandler(), ReadHeaderTimeout: 5 * time.Second}
	ui := &http.Server{Addr: env("APPROVAL_ADDR", ":8081"), Handler: b.ApprovalHandler(), ReadHeaderTimeout: 5 * time.Second}
	for _, s := range []*http.Server{api, ui} {
		go func() {
			if err := s.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error("listener failed", "addr", s.Addr, "error", err.Error())
				stop()
			}
		}()
	}
	log.Info("started", "event", "broker.started", "roles", len(roles), "approver_check", b.ApproverLogin != "")
	<-ctx.Done()
	sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	api.Shutdown(sh)
	ui.Shutdown(sh)
}
