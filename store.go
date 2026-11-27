package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

type State string

const (
	StatePending  State = "pending"
	StateApproved State = "approved"
	StateDenied   State = "denied"
	StateExpired  State = "expired"
	StateFailed   State = "failed"
)

type Action string

const (
	ActApprove1h Action = "approve-1h"
	ActApprove8h Action = "approve-8h"
	ActDeny      Action = "deny"
	ActRevoke    Action = "revoke"
)

func (a Action) TTL() time.Duration {
	switch a {
	case ActApprove1h:
		return time.Hour
	case ActApprove8h:
		return 8 * time.Hour
	}
	return 0
}

// Caller is who a request belongs to: the proven k8s-auth role plus the
// self-asserted session name (sessions share one pod and ServiceAccount).
type Caller struct {
	Role    string
	Session string
}

type Request struct {
	ID           string
	Caller       Caller
	Policy       string
	Reason       string
	Paths        []string
	RequestedTTL time.Duration
	CreatedAt    time.Time
	ExpiresAt    time.Time // approval window end

	State       State
	ApprovedTTL time.Duration
	Approver    string
	Error       string
	wrapToken   string
	wrapExpires time.Time
	delivered   bool
	Accessor    string

	done chan struct{}
}

type actionToken struct {
	reqID   string
	action  Action
	expires time.Time
	used    bool
}

var (
	ErrPending   = errors.New("this session already has a pending request")
	ErrRateLimit = errors.New("rate limit reached")
	ErrGone      = errors.New("link expired or already used")
	ErrNotFound  = errors.New("not found")
)

type Limits struct {
	PerSessionPerHour int
	GlobalPerHour     int
	ApprovalWindow    time.Duration
	WrapTTL           time.Duration
}

// Store holds all broker state in memory. A restart drops pending requests;
// issued tokens still expire on their own in OpenBao.
type Store struct {
	mu       sync.Mutex
	now      func() time.Time
	limits   Limits
	requests map[string]*Request
	actions  map[string]*actionToken // key: sha256(token) hex
	pending  map[Caller]string       // caller -> pending request id
	active   map[Caller]string       // caller -> accessor of live elevated token
	history  map[Caller][]time.Time
	global   []time.Time
}

func NewStore(l Limits, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{
		now: now, limits: l,
		requests: map[string]*Request{}, actions: map[string]*actionToken{},
		pending: map[Caller]string{}, active: map[Caller]string{},
		history: map[Caller][]time.Time{},
	}
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func prune(ts []time.Time, cutoff time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

// Create records a new pending request and returns it with one fresh
// approval-link token per decision action. Only hashes of those are kept.
func (s *Store) Create(c Caller, policy, reason string, paths []string, ttl time.Duration) (*Request, map[Action]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if id, ok := s.pending[c]; ok && s.requests[id].State == StatePending {
		return nil, nil, ErrPending
	}
	cutoff := now.Add(-time.Hour)
	s.history[c] = prune(s.history[c], cutoff)
	s.global = prune(s.global, cutoff)
	if len(s.history[c]) >= s.limits.PerSessionPerHour || len(s.global) >= s.limits.GlobalPerHour {
		return nil, nil, ErrRateLimit
	}
	s.history[c] = append(s.history[c], now)
	s.global = append(s.global, now)

	r := &Request{
		ID: randToken(12), Caller: c, Policy: policy, Reason: reason, Paths: paths,
		RequestedTTL: ttl, CreatedAt: now, ExpiresAt: now.Add(s.limits.ApprovalWindow),
		State: StatePending, done: make(chan struct{}),
	}
	s.requests[r.ID] = r
	s.pending[c] = r.ID
	links := map[Action]string{}
	for _, a := range []Action{ActApprove1h, ActApprove8h, ActDeny} {
		t := randToken(32)
		s.actions[hashToken(t)] = &actionToken{reqID: r.ID, action: a, expires: r.ExpiresAt}
		links[a] = t
	}
	return r, links, nil
}

// Peek resolves an approval-link token without consuming it, for the confirm page.
func (s *Store) Peek(token string) (Request, Action, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.actions[hashToken(token)]
	if !ok || at.used || !s.now().Before(at.expires) {
		return Request{}, "", ErrGone
	}
	r := s.requests[at.reqID]
	if r == nil || (at.action != ActRevoke && r.State != StatePending) {
		return Request{}, "", ErrGone
	}
	return *r, at.action, nil
}

// Consume atomically uses an approval-link token. For decision actions it
// also moves the request out of pending and burns the sibling links, so of
// two racing taps exactly one wins.
func (s *Store) Consume(token string) (*Request, Action, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.actions[hashToken(token)]
	if !ok || at.used || !s.now().Before(at.expires) {
		return nil, "", ErrGone
	}
	r := s.requests[at.reqID]
	if r == nil {
		return nil, "", ErrGone
	}
	if at.action == ActRevoke {
		at.used = true
		return r, at.action, nil
	}
	if r.State != StatePending {
		return nil, "", ErrGone
	}
	for _, other := range s.actions {
		if other.reqID == r.ID && other.action != ActRevoke {
			other.used = true
		}
	}
	if at.action == ActDeny {
		s.finish(r, StateDenied, "denied by approver")
	} else {
		// Stays "pending" to waiters until Issue or Fail; the links are gone.
		r.ApprovedTTL = at.action.TTL()
	}
	return r, at.action, nil
}

func (s *Store) finish(r *Request, st State, msg string) {
	r.State = st
	r.Error = msg
	if s.pending[r.Caller] == r.ID {
		delete(s.pending, r.Caller)
	}
	close(r.done)
}

// Issue records the wrapped token for delivery. It returns the accessor of
// the caller's previous elevated token, which the caller must revoke.
func (s *Store) Issue(id, approver string, w *Wrapped) (prevAccessor string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.requests[id]
	r.Approver = approver
	r.Accessor = w.Accessor
	r.wrapToken = w.WrapToken
	r.wrapExpires = s.now().Add(s.limits.WrapTTL)
	prevAccessor = s.active[r.Caller]
	s.active[r.Caller] = w.Accessor
	s.finish(r, StateApproved, "")
	return prevAccessor
}

func (s *Store) Fail(id, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.requests[id]; r != nil && r.State == StatePending {
		s.finish(r, StateFailed, msg)
	}
}

// AddRevokeLink makes a link that revokes the request's token, valid while
// the token lives.
func (s *Store) AddRevokeLink(id string, valid time.Duration) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := randToken(32)
	s.actions[hashToken(t)] = &actionToken{reqID: id, action: ActRevoke, expires: s.now().Add(valid)}
	return t
}

// Result is what the waiting CLI gets back.
type Result struct {
	Status    State  `json:"status"`
	WrapToken string `json:"wrap_token,omitempty"`
	TTL       string `json:"ttl,omitempty"`
	Error     string `json:"error,omitempty"`
}

func (s *Store) Get(c Caller, id string) (*Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.requests[id]
	if r == nil || r.Caller != c {
		return nil, ErrNotFound
	}
	return r, nil
}

// Collect returns the request's outcome. The wrapping token is handed out
// once and then dropped.
func (s *Store) Collect(r *Request) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	res := Result{Status: r.State, Error: r.Error}
	if r.State != StateApproved {
		return res
	}
	res.TTL = r.ApprovedTTL.String()
	switch {
	case r.delivered:
		res.Error = "wrapped token already delivered"
	case !s.now().Before(r.wrapExpires):
		res.Error = "wrapped token expired before collection"
	default:
		res.WrapToken = r.wrapToken
	}
	r.delivered = true
	r.wrapToken = ""
	return res
}

// Expire moves overdue pending requests to expired and drops stale state.
// It returns the requests that just expired.
func (s *Store) Expire() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []Request
	for id, r := range s.requests {
		if r.State == StatePending && r.ApprovedTTL == 0 && !now.Before(r.ExpiresAt) {
			s.finish(r, StateExpired, "no decision within the approval window")
			out = append(out, *r)
		}
		if r.wrapToken != "" && !now.Before(r.wrapExpires) {
			r.wrapToken = ""
		}
		if r.State != StatePending && now.Sub(r.CreatedAt) > 9*time.Hour {
			delete(s.requests, id)
		}
	}
	for h, at := range s.actions {
		if _, ok := s.requests[at.reqID]; !ok || !now.Before(at.expires) {
			delete(s.actions, h)
		}
	}
	return out
}

// TakeActive removes and returns the caller's live elevated token accessor.
func (s *Store) TakeActive(c Caller) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.active[c]
	delete(s.active, c)
	return a
}

// DropActive forgets accessor if it is still some caller's active token.
func (s *Store) DropActive(accessor string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, a := range s.active {
		if a == accessor {
			delete(s.active, c)
		}
	}
}
