package shush

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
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
