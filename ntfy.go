package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// Notifier publishes to ntfy with the JSON publish API.
type Notifier interface {
	Notify(ctx context.Context, m Message) error
}

type Message struct {
	Title    string
	Body     string
	Priority int
	Tags     []string
	Actions  []ViewAction
}

// ViewAction is an ntfy "view" action: it only opens a URL in the browser.
// The broker never uses "http" actions, so a tap can't decide anything without
// the confirm page.
type ViewAction struct {
	Label string
	URL   string
}

type Ntfy struct {
	URL   string // server base, e.g. http://ntfy.default.svc
	Topic string
	Token string
	HTTP  *http.Client
}

func (n *Ntfy) Notify(ctx context.Context, m Message) error {
	type action struct {
		Action string `json:"action"`
		Label  string `json:"label"`
		URL    string `json:"url"`
		Clear  bool   `json:"clear"`
	}
	acts := make([]action, 0, len(m.Actions))
	for _, a := range m.Actions {
		acts = append(acts, action{Action: "view", Label: a.Label, URL: a.URL, Clear: true})
	}
	body, err := json.Marshal(map[string]any{
		"topic": n.Topic, "title": m.Title, "message": m.Body,
		"priority": m.Priority, "tags": m.Tags, "actions": acts,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(n.URL, "/")+"/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if n.Token != "" {
		req.Header.Set("Authorization", "Bearer "+n.Token)
	}
	resp, err := n.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy publish: %d", resp.StatusCode)
	}
	return nil
}
