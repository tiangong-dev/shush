package shush

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// Client communicates with a shush agent over a Unix socket.
type Client struct {
	SocketPath string
	TTL        time.Duration
	Key        string
	Capability string

	// ServeArgs is the command and arguments used to auto-start the agent
	// when Set is called and no agent is running.
	// Defaults to [os.Executable(), "serve", "--socket"].
	ServeArgs []string
}

// NewClient creates a client bound to a key namespace.
func NewClient(socketPath, key string, ttl time.Duration) *Client {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Client{
		SocketPath: socketPath,
		TTL:        ttl,
		Key:        key,
		Capability: ResolveCapability(nil),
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
	if err != nil || !resp.Found {
		return nil, false, nil
	}
	secret, err := base64.StdEncoding.DecodeString(resp.SecretB64)
	if err != nil || len(secret) == 0 {
		return nil, false, nil
	}
	return secret, true, nil
}

// Set stores a secret in the agent with the configured TTL.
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

	capability := strings.TrimSpace(c.Capability)
	if err := PingWithCapability(c.SocketPath, capability); err != nil {
		if !isDialError(err) {
			return err
		}
		if err := startProcess(c.SocketPath, c.ServeArgs, capability); err != nil {
			return err
		}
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
	return err
}

// ClearPrefix removes cached secrets whose keys start with the provided prefix.
func (c *Client) ClearPrefix(prefix string) error {
	if !c.IsEnabled() || strings.TrimSpace(prefix) == "" {
		return nil
	}
	_, err := c.do(request{
		Action:    actionClear,
		KeyPrefix: prefix,
	})
	return err
}

// ClearByKeyPattern removes cached secrets by glob pattern.
func (c *Client) ClearByKeyPattern(pattern string) error {
	if !c.IsEnabled() || strings.TrimSpace(pattern) == "" {
		return nil
	}
	_, err := c.do(request{
		Action:     actionClear,
		KeyPattern: pattern,
	})
	return err
}

func (c *Client) do(req request) (response, error) {
	if strings.TrimSpace(req.Capability) == "" {
		req.Capability = strings.TrimSpace(c.Capability)
	}

	conn, err := net.DialTimeout("unix", c.SocketPath, DefaultDialTimeout)
	if err != nil {
		return response{}, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(DefaultReqTimeout))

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
		return response{}, decodeRemoteError(resp.Error)
	}
	return resp, nil
}

// isDialError reports whether err indicates that the agent socket is
// unreachable (missing or refusing connections), distinguishing transport
// failures from protocol-level rejections like capability errors.
func isDialError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
		return true
	}
	if os.IsNotExist(err) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return false
}

// decodeRemoteError rebinds sentinel errors that travel as strings over the
// wire so callers can use errors.Is across the process boundary.
func decodeRemoteError(msg string) error {
	trimmed := strings.TrimSpace(msg)
	if trimmed == "" {
		return errors.New("agent request failed")
	}
	switch trimmed {
	case ErrCapabilityRequired.Error():
		return fmt.Errorf("%w", ErrCapabilityRequired)
	case ErrCapabilityInvalid.Error():
		return fmt.Errorf("%w", ErrCapabilityInvalid)
	}
	return errors.New(trimmed)
}
