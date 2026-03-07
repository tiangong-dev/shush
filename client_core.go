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
	if _, err := c.do(req); err == nil {
		return nil
	}

	capability := strings.TrimSpace(c.Capability)
	if capability == "" {
		capability = ResolveCapability(nil)
	}
	if err := startProcess(c.SocketPath, c.ServeArgs, capability); err != nil {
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
		if req.Capability == "" {
			req.Capability = ResolveCapability(nil)
		}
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
		if strings.TrimSpace(resp.Error) == "" {
			return response{}, errors.New("agent request failed")
		}
		return response{}, errors.New(resp.Error)
	}
	return resp, nil
}
