package shush

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Client communicates with a shush agent over a Unix socket.
type Client struct {
	SocketPath string
	TTL        time.Duration
	Key        string
	Options    ClientOptions

	// ServeArgs is the command and arguments used to auto-start the agent
	// when Set is called and no agent is running.
	// Defaults to [os.Executable(), "serve", "--socket"].
	// For onessh: []string{"onessh", "agent", "serve", "--socket"}
	ServeArgs []string
}

// ClientOptions controls client dial/request/startup timeouts.
type ClientOptions struct {
	DialTimeout          time.Duration
	RequestTimeout       time.Duration
	StartupTimeout       time.Duration
	StartupProbeInterval time.Duration
}

// NewClient creates a client bound to a key namespace.
func NewClient(socketPath, key string, ttl time.Duration) *Client {
	return NewClientWithOptions(socketPath, key, ttl, ClientOptions{})
}

// NewClientWithOptions creates a client bound to a key namespace and options.
func NewClientWithOptions(socketPath, key string, ttl time.Duration, options ClientOptions) *Client {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Client{
		SocketPath: socketPath,
		TTL:        ttl,
		Key:        key,
		Options:    options,
	}
}

// IsEnabled returns true if the client has a socket path configured.
func (c *Client) IsEnabled() bool {
	return strings.TrimSpace(c.SocketPath) != ""
}

// Get retrieves a cached secret. Returns (nil, false, nil) if not found.
func (c *Client) Get() ([]byte, bool, error) {
	if !c.IsEnabled() {
		return nil, false, nil
	}
	resp, err := c.do(request{
		Action: actionGet,
		Key:    c.Key,
	})
	if err != nil {
		return nil, false, nil
	}
	if !resp.Found {
		return nil, false, nil
	}
	secret, err := base64.StdEncoding.DecodeString(resp.SecretB64)
	if err != nil || len(secret) == 0 {
		return nil, false, nil
	}
	return secret, true, nil
}

// Set stores a secret in the agent with the configured TTL.
// If the agent is not running, it attempts to auto-start it using execPath.
func (c *Client) Set(secret []byte) error {
	if !c.IsEnabled() || len(secret) == 0 {
		return nil
	}

	req := request{
		Action:    actionSet,
		Key:       c.Key,
		SecretB64: base64.StdEncoding.EncodeToString(secret),
		ExpiresAt: time.Now().Add(c.TTL).Unix(),
	}
	if _, err := c.do(req); err == nil {
		return nil
	}

	if err := startProcessWithOptions(c.SocketPath, c.ServeArgs, c.resolvedOptions()); err != nil {
		return err
	}
	_, err := c.do(req)
	return err
}

// Clear removes the cached secret for this key.
func (c *Client) Clear() error {
	if !c.IsEnabled() {
		return nil
	}
	_, err := c.do(request{
		Action: actionClear,
		Key:    c.Key,
	})
	if err != nil {
		return nil
	}
	return nil
}

// ClearPrefix removes cached secrets whose keys start with the provided prefix.
func (c *Client) ClearPrefix(prefix string) error {
	if !c.IsEnabled() {
		return nil
	}
	if strings.TrimSpace(prefix) == "" {
		return nil
	}
	_, err := c.do(request{
		Action:    actionClear,
		KeyPrefix: prefix,
	})
	return err
}

// ClearByKeyPattern removes cached secrets by glob pattern.
// Pattern syntax follows path.Match semantics.
func (c *Client) ClearByKeyPattern(pattern string) error {
	if !c.IsEnabled() {
		return nil
	}
	if strings.TrimSpace(pattern) == "" {
		return nil
	}
	_, err := c.do(request{
		Action:     actionClear,
		KeyPattern: pattern,
	})
	return err
}

func (c *Client) do(req request) (response, error) {
	opts := c.resolvedOptions()
	conn, err := net.DialTimeout("unix", c.SocketPath, opts.DialTimeout)
	if err != nil {
		return response{}, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(opts.RequestTimeout))

	encoder := json.NewEncoder(conn)
	decoder := json.NewDecoder(conn)
	if err := encoder.Encode(req); err != nil {
		return response{}, err
	}

	var resp response
	if err := decoder.Decode(&resp); err != nil {
		return response{}, err
	}
	if !resp.OK {
		if strings.TrimSpace(resp.Error) == "" {
			return response{}, errors.New("agent request failed")
		}
		return response{}, errors.New(resp.Error)
	}
	return resp, nil
}

func (c *Client) resolvedOptions() ClientOptions {
	opts := c.Options
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = DefaultDialTimeout
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = DefaultReqTimeout
	}
	if opts.StartupTimeout <= 0 {
		opts.StartupTimeout = DefaultStartupTimeout
	}
	if opts.StartupProbeInterval <= 0 {
		opts.StartupProbeInterval = DefaultStartupProbeInterval
	}
	if opts.StartupProbeInterval > opts.StartupTimeout {
		opts.StartupProbeInterval = opts.StartupTimeout
	}
	return opts
}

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

// Ping checks if an agent is running at the given socket path.
func Ping(socketPath string) error {
	return PingWithOptions(socketPath, ClientOptions{})
}

// PingWithOptions checks if an agent is running with client options.
func PingWithOptions(socketPath string, options ClientOptions) error {
	client := &Client{
		SocketPath: socketPath,
		Options:    options,
	}
	_, err := client.do(request{Action: actionPing})
	return err
}

// Stop requests the agent to shut down.
func Stop(socketPath string) error {
	return StopWithOptions(socketPath, ClientOptions{})
}

// StopWithOptions requests the agent to shut down with client options.
func StopWithOptions(socketPath string, options ClientOptions) error {
	client := &Client{
		SocketPath: socketPath,
		Options:    options,
	}
	_, err := client.do(request{Action: actionStop})
	return err
}

// ClearAll removes all cached secrets and tokens from the agent.
func ClearAll(socketPath string) error {
	return ClearAllWithOptions(socketPath, ClientOptions{})
}

// ClearAllWithOptions removes all cached secrets and tokens with client options.
func ClearAllWithOptions(socketPath string, options ClientOptions) error {
	client := &Client{
		SocketPath: socketPath,
		Options:    options,
	}
	if _, err := client.do(request{Action: actionClear}); err != nil {
		return err
	}
	_, err := client.do(request{Action: actionClearToken})
	return err
}

// ClearPrefix removes all cached secrets whose keys start with the prefix.
func ClearPrefix(socketPath, prefix string) error {
	client := &Client{SocketPath: socketPath}
	return client.ClearPrefix(prefix)
}

// ClearByKeyPattern removes all cached secrets matching the glob pattern.
func ClearByKeyPattern(socketPath, pattern string) error {
	client := &Client{SocketPath: socketPath}
	return client.ClearByKeyPattern(pattern)
}

// StartProcess starts an agent server in a background process.
// serveArgs specifies the full command and arguments (the socket path is appended).
// If serveArgs is nil, defaults to [os.Executable(), "serve", "--socket"].
func StartProcess(socketPath string, serveArgs []string) error {
	return StartProcessWithOptions(socketPath, serveArgs, ClientOptions{})
}

// StartProcessWithOptions starts an agent server in a background process with client options.
func StartProcessWithOptions(socketPath string, serveArgs []string, options ClientOptions) error {
	return startProcessWithOptions(socketPath, serveArgs, options)
}

func startProcess(socketPath string, serveArgs []string) error {
	return startProcessWithOptions(socketPath, serveArgs, ClientOptions{})
}

func startProcessWithOptions(socketPath string, serveArgs []string, options ClientOptions) error {
	normalizedOptions := options
	if normalizedOptions.DialTimeout <= 0 {
		normalizedOptions.DialTimeout = DefaultDialTimeout
	}
	if normalizedOptions.RequestTimeout <= 0 {
		normalizedOptions.RequestTimeout = DefaultReqTimeout
	}
	if normalizedOptions.StartupTimeout <= 0 {
		normalizedOptions.StartupTimeout = DefaultStartupTimeout
	}
	if normalizedOptions.StartupProbeInterval <= 0 {
		normalizedOptions.StartupProbeInterval = DefaultStartupProbeInterval
	}
	if normalizedOptions.StartupProbeInterval > normalizedOptions.StartupTimeout {
		normalizedOptions.StartupProbeInterval = normalizedOptions.StartupTimeout
	}

	if err := PingWithOptions(socketPath, normalizedOptions); err == nil {
		return nil
	}

	if len(serveArgs) == 0 {
		exePath, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve executable path: %w", err)
		}
		serveArgs = []string{exePath, "serve", "--socket"}
	}

	args := append(serveArgs[1:], socketPath)
	cmd := exec.Command(serveArgs[0], args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start agent process: %w", err)
	}
	_ = cmd.Process.Release()

	deadline := time.Now().Add(normalizedOptions.StartupTimeout)
	var lastErr error
	for {
		time.Sleep(normalizedOptions.StartupProbeInterval)
		lastErr = PingWithOptions(socketPath, normalizedOptions)
		if lastErr == nil {
			return nil
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return fmt.Errorf("wait for agent startup: %w", lastErr)
}

func generateToken() (string, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// Wipe zeroes out a byte slice to remove sensitive data from memory.
func Wipe(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
