package shush

import (
	"errors"
	"sync"
	"time"
)

// ErrCapabilityRequired is returned when an agent requires a capability
// but the request did not include one.
var ErrCapabilityRequired = errors.New("forbidden: capability required")

// ErrCapabilityInvalid is returned when an agent rejects a capability mismatch.
var ErrCapabilityInvalid = errors.New("forbidden: invalid capability")

const (
	DefaultDialTimeout = 300 * time.Millisecond
	DefaultReqTimeout  = 2 * time.Second
	DefaultTTL         = 10 * time.Minute

	defaultTokenTTL     = 2 * time.Minute
	defaultTokenMaxUses = 8
	tokenBytes          = 24
)

const (
	actionPing       = "ping"
	actionGet        = "get"
	actionSet        = "set"
	actionClear      = "clear"
	actionStop       = "stop"
	actionSetToken   = "set_token"
	actionGetToken   = "get_token"
	actionClearToken = "clear_token"
)

type request struct {
	Action     string `json:"action"`
	Key        string `json:"key,omitempty"`
	KeyPrefix  string `json:"key_prefix,omitempty"`
	KeyPattern string `json:"key_pattern,omitempty"`
	Capability string `json:"cap,omitempty"`
	SecretB64  string `json:"secret_b64,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	Token      string `json:"token,omitempty"`
	MaxUses    int    `json:"max_uses,omitempty"`
}

type response struct {
	OK        bool   `json:"ok"`
	Found     bool   `json:"found,omitempty"`
	SecretB64 string `json:"secret_b64,omitempty"`
	Error     string `json:"error,omitempty"`
}

type agentState struct {
	mu                sync.Mutex
	entries           map[string]entry
	tokenEntries      map[string]tokenEntry
	requireCapability bool
	capabilityHash    [32]byte
}

type entry struct {
	secret    []byte
	expiresAt int64
}

type tokenEntry struct {
	secret    []byte
	expiresAt int64
	remaining int
}
