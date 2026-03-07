package shush

import (
	"sync"
	"time"
)

const (
	DefaultDialTimeout          = 300 * time.Millisecond
	DefaultReqTimeout           = 2 * time.Second
	DefaultStartupTimeout       = 1 * time.Second
	DefaultStartupProbeInterval = 25 * time.Millisecond
	DefaultTTL                  = 10 * time.Minute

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
	Action               string `json:"action"`
	Key                  string `json:"key,omitempty"`
	KeyPrefix            string `json:"key_prefix,omitempty"`
	KeyPattern           string `json:"key_pattern,omitempty"`
	SecretB64            string `json:"secret_b64,omitempty"`
	ExpiresAt            int64  `json:"expires_at,omitempty"`
	Token                string `json:"token,omitempty"`
	MaxUses              int    `json:"max_uses,omitempty"`
	BindPID              int    `json:"bind_pid,omitempty"`
	BindProcessStartTime int64  `json:"bind_process_start_time,omitempty"`
	BindParentPID        int    `json:"bind_parent_pid,omitempty"`
	BindAncestorPID      int    `json:"bind_ancestor_pid,omitempty"`
	BindExecutable       string `json:"bind_executable,omitempty"`

	PeerPID int `json:"-"`
}

type response struct {
	OK        bool   `json:"ok"`
	Found     bool   `json:"found,omitempty"`
	SecretB64 string `json:"secret_b64,omitempty"`
	Error     string `json:"error,omitempty"`
}

type agentState struct {
	mu           sync.Mutex
	entries      map[string]entry
	tokenEntries map[string]tokenEntry
}

type entry struct {
	secret    []byte
	expiresAt int64
}

type tokenEntry struct {
	secret               []byte
	expiresAt            int64
	remaining            int
	bindPID              int
	bindProcessStartTime int64
	bindParentPID        int
	bindAncestorPID      int
	bindExecutable       string
}
