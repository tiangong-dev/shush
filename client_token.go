package shush

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// RegisterToken registers a one-time-use secret token in the agent.
// Returns the token string and a cleanup function.
func RegisterToken(socketPath, secret string, ttl time.Duration, maxUses int) (string, func(), error) {
	return RegisterTokenWithOptions(socketPath, secret, TokenOptions{
		TTL:     ttl,
		MaxUses: maxUses,
	})
}

// TokenOptions configures token registration behavior.
type TokenOptions struct {
	TTL                  time.Duration
	MaxUses              int
	BindPID              int
	BindProcessStartTime int64
	BindParentPID        int
	BindAncestorPID      int
	BindExecutable       string
	ClientOptions        ClientOptions
}

// NewShortLivedSingleUseTokenOptions returns a single-use short-lived template.
func NewShortLivedSingleUseTokenOptions() TokenOptions {
	return TokenOptions{
		TTL:     15 * time.Second,
		MaxUses: 1,
	}
}

// NewPIDBoundTokenOptions builds options bound to a specific process instance.
func NewPIDBoundTokenOptions(pid int, ttl time.Duration, maxUses int) (TokenOptions, error) {
	startTime, err := ProcessStartTime(pid)
	if err != nil {
		return TokenOptions{}, err
	}
	return TokenOptions{
		TTL:                  ttl,
		MaxUses:              maxUses,
		BindPID:              pid,
		BindProcessStartTime: startTime,
	}, nil
}

// NewAncestorPIDBoundTokenOptions builds options bound to a resolver ancestor PID.
func NewAncestorPIDBoundTokenOptions(ancestorPID int, ttl time.Duration, maxUses int) TokenOptions {
	return TokenOptions{
		TTL:             ttl,
		MaxUses:         maxUses,
		BindAncestorPID: ancestorPID,
	}
}

// NewParentPIDBoundTokenOptions builds options bound to a resolver parent PID.
func NewParentPIDBoundTokenOptions(parentPID int, ttl time.Duration, maxUses int) TokenOptions {
	return TokenOptions{
		TTL:           ttl,
		MaxUses:       maxUses,
		BindParentPID: parentPID,
	}
}

// NewExecutableBoundTokenOptions builds options bound to a resolver executable.
func NewExecutableBoundTokenOptions(executable string, ttl time.Duration, maxUses int) TokenOptions {
	return TokenOptions{
		TTL:            ttl,
		MaxUses:        maxUses,
		BindExecutable: strings.TrimSpace(executable),
	}
}

// RegisterTokenWithOptions registers a token with optional binding constraints.
// Returns the token string and a cleanup function.
func RegisterTokenWithOptions(socketPath, secret string, opts TokenOptions) (string, func(), error) {
	if strings.TrimSpace(secret) == "" {
		return "", nil, errors.New("secret must not be empty")
	}
	if opts.TTL <= 0 {
		opts.TTL = defaultTokenTTL
	}
	if opts.MaxUses <= 0 {
		opts.MaxUses = defaultTokenMaxUses
	}
	if opts.BindPID < 0 {
		return "", nil, errors.New("bind_pid must not be negative")
	}
	if opts.BindProcessStartTime < 0 {
		return "", nil, errors.New("bind_process_start_time must not be negative")
	}
	if opts.BindParentPID < 0 {
		return "", nil, errors.New("bind_parent_pid must not be negative")
	}
	if opts.BindAncestorPID < 0 {
		return "", nil, errors.New("bind_ancestor_pid must not be negative")
	}
	if opts.BindProcessStartTime > 0 && opts.BindPID <= 0 {
		return "", nil, errors.New("bind_pid is required when bind_process_start_time is set")
	}
	if opts.BindParentPID > 0 && opts.BindAncestorPID > 0 {
		return "", nil, errors.New("bind_parent_pid cannot be combined with bind_ancestor_pid")
	}
	if opts.BindExecutable != "" && strings.ContainsAny(opts.BindExecutable, "\x00\r\n\t") {
		return "", nil, errors.New("bind_executable contains invalid characters")
	}

	if err := startProcessWithOptions(socketPath, nil, opts.ClientOptions); err != nil {
		return "", nil, err
	}

	token, err := generateToken()
	if err != nil {
		return "", nil, err
	}
	client := &Client{
		SocketPath: socketPath,
		Options:    opts.ClientOptions,
	}
	_, err = client.do(request{
		Action:               actionSetToken,
		Token:                token,
		SecretB64:            base64.StdEncoding.EncodeToString([]byte(secret)),
		ExpiresAt:            time.Now().Add(opts.TTL).Unix(),
		MaxUses:              opts.MaxUses,
		BindPID:              opts.BindPID,
		BindProcessStartTime: opts.BindProcessStartTime,
		BindParentPID:        opts.BindParentPID,
		BindAncestorPID:      opts.BindAncestorPID,
		BindExecutable:       strings.TrimSpace(opts.BindExecutable),
	})
	if err != nil {
		return "", nil, err
	}

	cleanup := func() {
		_, _ = client.do(request{
			Action: actionClearToken,
			Token:  token,
		})
	}
	return token, cleanup, nil
}

// ResolveToken retrieves and consumes a one-time token.
func ResolveToken(socketPath, token string) (string, error) {
	return ResolveTokenWithOptions(socketPath, token, ClientOptions{})
}

// ResolveTokenWithOptions retrieves and consumes a one-time token with client options.
func ResolveTokenWithOptions(socketPath, token string, options ClientOptions) (string, error) {
	client := &Client{
		SocketPath: socketPath,
		Options:    options,
	}
	resp, err := client.do(request{
		Action: actionGetToken,
		Token:  token,
	})
	if err != nil {
		return "", err
	}
	if !resp.Found {
		return "", errors.New("token not found or expired")
	}
	secret, err := base64.StdEncoding.DecodeString(resp.SecretB64)
	if err != nil || len(secret) == 0 {
		return "", errors.New("invalid token secret payload")
	}
	return string(secret), nil
}

func generateToken() (string, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
