package websocket

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/nat64"
	"github.com/fosrl/newt/util"
	"github.com/gorilla/websocket"
)

// userAgent is sent on token requests and websocket connections.
var userAgent = "olm"

// SetUserAgent sets the User-Agent sent to the Pangolin server.
// Call it once at startup, before any Client connects.
func SetUserAgent(ua string) { userAgent = ua }

// writeDeadline bounds how long a websocket write may block before it is
// treated as a failure. Without this, a write to a TCP connection whose
// underlying network interface has disappeared (e.g. laptop sleep/resume,
// Wi-Fi roam) can sit buffered in the kernel for minutes without erroring,
// which prevents the ping monitor from ever detecting the dead connection
// and reconnecting.
const writeDeadline = 10 * time.Second

// AuthError represents an authentication/authorization error (401/403)
type AuthError struct {
	StatusCode int
	Message    string
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("authentication error (status %d): %s", e.StatusCode, e.Message)
}

// IsAuthError checks if an error is an authentication error
func IsAuthError(err error) bool {
	_, ok := err.(*AuthError)
	return ok
}

type TokenResponse struct {
	Data struct {
		Token         string     `json:"token"`
		ExitNodes     []ExitNode `json:"exitNodes"`
		ServerVersion string     `json:"serverVersion"`
	} `json:"data"`
	Success bool   `json:"success"`
	Message string `json:"message"`
}

type ExitNode struct {
	Endpoint  string `json:"endpoint"`
	RelayPort uint16 `json:"relayPort"`
	PublicKey string `json:"publicKey"`
	SiteIds   []int  `json:"siteIds"`
}

type WSMessage struct {
	Type          string      `json:"type"`
	Data          interface{} `json:"data"`
	ConfigVersion int         `json:"configVersion,omitempty"`
}

// this is not json anymore
type Config struct {
	ID            string
	Secret        string
	Endpoint      string
	TlsClientCert string // legacy PKCS12 file path
	UserToken     string // optional user token for websocket authentication
	OrgID         string // optional organization ID for websocket authentication
}

type Client struct {
	config            *Config
	conn              *websocket.Conn
	connMux           sync.Mutex // protects conn: reads, writes, and the reconnect compare-and-clear
	baseURL           string
	handlers          map[string]MessageHandler
	done              chan struct{}
	handlersMux       sync.RWMutex
	reconnectInterval time.Duration
	isConnected       bool
	isDisconnected    bool // Flag to track if client is intentionally disconnected
	reconnectMux      sync.RWMutex
	cancelDial        context.CancelFunc // stops the dial in progress, guarded by connMux
	pingInterval      time.Duration
	pongWait          time.Duration // read deadline window; if no pong/message arrives within it, the connection is considered dead
	onConnect         func() error
	onTokenUpdate     func(token string, exitNodes []ExitNode)
	onAuthError       func(statusCode int, message string) // Callback for auth errors
	onDialTargets     func(ips []string)                   // Callback with the server IPs about to be dialed, see dialContext
	publicDNS         func() []string                      // Provides the DNS servers used to resolve the server host, see dialContext
	writeMux          sync.Mutex
	clientType        string // Type of client (e.g., "newt", "olm")
	tlsConfig         TLSConfig
	configNeedsSave   bool // Flag to track if config needs to be saved
	configVersion     int  // Latest config version received from server
	configVersionMux  sync.RWMutex
	token             string                // Cached authentication token
	exitNodes         []ExitNode            // Cached exit nodes from token response
	serverVersion     string                // Server version from the last token response
	tokenMux          sync.RWMutex          // Protects token, exitNodes and serverVersion
	forceNewToken     bool                  // Flag to force fetching a new token on next connection
	processingMessage bool                  // Flag to track if a message is currently being processed
	processingMux     sync.RWMutex          // Protects processingMessage
	processingWg      sync.WaitGroup        // WaitGroup to wait for message processing to complete
	getPingData       func() map[string]any // Callback to get additional ping data
	pingStarted       bool                  // Flag to track if ping monitor has been started
	pingStartedMux    sync.Mutex            // Protects pingStarted
	pingDone          chan struct{}         // Channel to stop the ping monitor independently
}

type ClientOption func(*Client)

type MessageHandler func(message WSMessage)

// TLSConfig holds TLS configuration options
type TLSConfig struct {
	// New separate certificate support
	ClientCertFile string
	ClientKeyFile  string
	CAFiles        []string

	// Existing PKCS12 support (deprecated)
	PKCS12File string
}

// WithBaseURL sets the base URL for the client
func WithBaseURL(url string) ClientOption {
	return func(c *Client) {
		c.baseURL = url
	}
}

// WithTLSConfig sets the TLS configuration for the client
func WithTLSConfig(config TLSConfig) ClientOption {
	return func(c *Client) {
		c.tlsConfig = config
		// For backward compatibility, also set the legacy field
		if config.PKCS12File != "" {
			c.config.TlsClientCert = config.PKCS12File
		}
	}
}

// WithPingDataProvider sets a callback to provide additional data for ping messages
func WithPingDataProvider(fn func() map[string]any) ClientOption {
	return func(c *Client) {
		c.getPingData = fn
	}
}

// WithPublicDNSProvider sets a callback returning the DNS servers ("ip:port")
// used to resolve the server host when dialing (see dialContext). Called on
// every dial, so it may return a value that changes over time. If unset, or
// if every server fails, the platform resolver is used.
func WithPublicDNSProvider(fn func() []string) ClientOption {
	return func(c *Client) {
		c.publicDNS = fn
	}
}

func (c *Client) OnConnect(callback func() error) {
	c.onConnect = callback
}

func (c *Client) OnTokenUpdate(callback func(token string, exitNodes []ExitNode)) {
	c.onTokenUpdate = callback
}

func (c *Client) OnAuthError(callback func(statusCode int, message string)) {
	c.onAuthError = callback
}

// OnDialTargets sets a callback invoked synchronously with every IP address
// the server host resolved to, immediately before each dial (token fetch and
// websocket). The callback runs before any packet is sent to those addresses,
// so it can install routes for them - see dialContext.
func (c *Client) OnDialTargets(callback func(ips []string)) {
	c.onDialTargets = callback
}

// dialContext is the dial function for every connection to the server (token
// fetch and websocket, including through a proxy). It resolves the host
// itself rather than leaving it to net.Dialer, reports the resulting IPs via
// onDialTargets, and then dials only those IPs - so the caller knows exactly
// which addresses the connection can use and can keep them off the gateway
// (full-tunnel) default route before the first packet is sent. Each dial
// resolves again, so DNS changes are picked up on the next (re)connect; the
// address of a connection that is already established never changes.
func (c *Client) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	ips, err := c.resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve %s: %w", host, err)
	}

	if c.onDialTargets != nil {
		c.onDialTargets(ips)
	}

	dialer := net.Dialer{Timeout: 10 * time.Second}
	var lastErr error
	for _, ip := range withNAT64(ips) {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return conn, nil
		}
		if lastErr != nil {
			logger.Debug("websocket: dial to %s failed: %v", host, lastErr)
		}
		lastErr = err
	}
	return nil, lastErr
}

// resolve looks up the server host. It returns as soon as ctx is done: after a network
// change the lookup may be waiting for a DNS server that only the old network could reach.
func (c *Client) resolve(ctx context.Context, host string) ([]string, error) {
	type result struct {
		ips []string
		err error
	}
	done := make(chan result, 1)
	go func() {
		var publicDNS []string
		if c.publicDNS != nil {
			publicDNS = c.publicDNS()
		}
		ips, err := util.ResolveDomainAllUpstream(host, publicDNS)
		done <- result{ips, err}
	}()
	select {
	case r := <-done:
		return r.ips, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// withNAT64 appends, after the resolved addresses, the NAT64-synthesized
// form of each IPv4 one when the network has a NAT64 prefix (see package
// nat64). On an IPv6-only network the IPv4 dial fails at once with "network
// is unreachable" and the synthesized address is the one that connects; Go
// never gets the OS's own synthesis because it does not dial through
// getaddrinfo. The synthesized addresses are not reported to onDialTargets:
// those are used for IPv4 bypass routes, and the provider's own IPv6 traffic
// does not need one. See https://github.com/fosrl/apple/issues/88.
func withNAT64(ips []string) []string {
	if !nat64.Current().IsValid() {
		return ips
	}
	out := append([]string(nil), ips...)
	for _, ip := range ips {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		if synth, ok := nat64.Synthesize(addr); ok && !slices.Contains(out, synth.String()) {
			out = append(out, synth.String())
		}
	}
	return out
}

// NewClient creates a new websocket client
func NewClient(ID, secret, userToken, orgId, endpoint string, pingInterval time.Duration, opts ...ClientOption) (*Client, error) {
	config := &Config{
		ID:        ID,
		Secret:    secret,
		Endpoint:  endpoint,
		UserToken: userToken,
		OrgID:     orgId,
	}

	// Read deadline window: must exceed pingInterval so a healthy connection
	// (which gets a pong/message at least every pingInterval) is never torn
	// down, but a dead/half-open one — including one where writes keep
	// "succeeding" because small pings fit in the kernel send buffer even
	// under total packet loss — is detected within ~2 ping cycles.
	pongWait := pingInterval * 2
	if pongWait < 20*time.Second {
		pongWait = 20 * time.Second
	}

	client := &Client{
		config:            config,
		baseURL:           endpoint, // default value
		handlers:          make(map[string]MessageHandler),
		done:              make(chan struct{}),
		reconnectInterval: 3 * time.Second,
		isConnected:       false,
		pingInterval:      pingInterval,
		pongWait:          pongWait,
		clientType:        "olm",
		pingDone:          make(chan struct{}),
	}

	// Apply options before loading config
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		opt(client)
	}

	return client, nil
}

func (c *Client) GetConfig() *Config {
	return c.config
}

// getConn returns the current connection, or nil if not connected.
func (c *Client) getConn() *websocket.Conn {
	c.connMux.Lock()
	defer c.connMux.Unlock()
	return c.conn
}

// setConn replaces the current connection.
func (c *Client) setConn(conn *websocket.Conn) {
	c.connMux.Lock()
	c.conn = conn
	c.connMux.Unlock()
}

// clearConnIfCurrent nils out c.conn only if it is still set to old, and
// reports whether it did so. Reconnects are triggered independently by the
// read pump (on a read error) and by sendPing (on a write error), and both
// can fire for the same dead connection at once.
func (c *Client) clearConnIfCurrent(old *websocket.Conn) bool {
	c.connMux.Lock()
	defer c.connMux.Unlock()
	if c.conn != old {
		return false
	}
	c.conn = nil
	return true
}

// Connect establishes the WebSocket connection
func (c *Client) Connect() error {
	if c.isDisconnected {
		c.isDisconnected = false
	}
	go c.connectWithRetry()
	return nil
}

// Close closes the WebSocket connection gracefully
func (c *Client) Close() error {
	if c == nil {
		return nil
	}

	// Signal shutdown to all goroutines first
	select {
	case <-c.done:
		// Already closed
		return nil
	default:
		close(c.done)
	}

	// Set connection status to false
	c.setConnected(false)

	// Close the WebSocket connection gracefully
	if conn := c.getConn(); conn != nil {
		// Send close message
		c.writeMux.Lock()
		conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
		c.writeMux.Unlock()

		// Close the connection
		return conn.Close()
	}

	return nil
}

// Disconnect cleanly closes the websocket connection and suspends message intervals, but allows reconnecting later.
func (c *Client) Disconnect() error {
	if c == nil {
		return nil
	}

	c.isDisconnected = true
	c.setConnected(false)

	// Stop the ping monitor
	c.stopPingMonitor()

	// Wait for any message currently being processed to complete
	c.processingWg.Wait()

	if conn := c.getConn(); conn != nil {
		c.writeMux.Lock()
		conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
		c.writeMux.Unlock()
		err := conn.Close()
		c.clearConnIfCurrent(conn)
		return err
	}
	return nil
}

// SendMessage sends a message through the WebSocket connection
func (c *Client) SendMessage(messageType string, data interface{}) error {
	if c == nil {
		return fmt.Errorf("client is nil")
	}
	conn := c.getConn()
	if c.isDisconnected || conn == nil {
		return fmt.Errorf("not connected")
	}

	msg := WSMessage{
		Type: messageType,
		Data: data,
	}

	logger.Debug("websocket: Sending message: %s, data: %+v", messageType, redactSecrets(data))

	c.writeMux.Lock()
	defer c.writeMux.Unlock()
	if err := conn.SetWriteDeadline(time.Now().Add(writeDeadline)); err != nil {
		return err
	}
	return conn.WriteJSON(msg)
}

// SendMessageNoLog is SendMessage without the debug log of the payload. Use it
// for large messages such as batched logs.
func (c *Client) SendMessageNoLog(messageType string, data interface{}) error {
	if c == nil {
		return fmt.Errorf("client is nil")
	}
	conn := c.getConn()
	if c.isDisconnected || conn == nil {
		return fmt.Errorf("not connected")
	}

	msg := WSMessage{
		Type: messageType,
		Data: data,
	}

	c.writeMux.Lock()
	defer c.writeMux.Unlock()
	if err := conn.SetWriteDeadline(time.Now().Add(writeDeadline)); err != nil {
		return err
	}
	return conn.WriteJSON(msg)
}

func (c *Client) SendMessageInterval(messageType string, data interface{}, interval time.Duration, maxAttempts int) (stop func(), update func(newData interface{})) {
	if c == nil {
		return func() {}, func(interface{}) {}
	}

	stopChan := make(chan struct{})
	updateChan := make(chan interface{})
	var dataMux sync.Mutex
	currentData := data

	go func() {
		count := 0

		send := func() {
			if c.isDisconnected || c.getConn() == nil {
				return
			}
			err := c.SendMessage(messageType, currentData)
			if err != nil {
				logger.Error("websocket: Failed to send message: %v", err)
			}
			count++
		}

		send() // Send immediately

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if maxAttempts != -1 && count >= maxAttempts {
					logger.Info("websocket: SendMessageInterval timed out after %d attempts for message type: %s", maxAttempts, messageType)
					return
				}
				dataMux.Lock()
				send()
				dataMux.Unlock()
			case newData := <-updateChan:
				dataMux.Lock()
				// Merge newData into currentData if both are maps
				if currentMap, ok := currentData.(map[string]interface{}); ok {
					if newMap, ok := newData.(map[string]interface{}); ok {
						// Update or add keys from newData
						for key, value := range newMap {
							currentMap[key] = value
						}
						currentData = currentMap
					} else {
						// If newData is not a map, replace entirely
						currentData = newData
					}
				} else {
					// If currentData is not a map, replace entirely
					currentData = newData
				}
				dataMux.Unlock()
			case <-stopChan:
				return
			}
			// Suspend sending if disconnected
			for c.isDisconnected {
				select {
				case <-stopChan:
					return
				case <-time.After(500 * time.Millisecond):
				}
			}
		}
	}()
	return func() {
			close(stopChan)
		}, func(newData interface{}) {
			select {
			case updateChan <- newData:
			case <-stopChan:
				// Channel is closed, ignore update
			}
		}
}

// RegisterHandler registers a handler for a specific message type
func (c *Client) RegisterHandler(messageType string, handler MessageHandler) {
	c.handlersMux.Lock()
	defer c.handlersMux.Unlock()
	c.handlers[messageType] = handler
}

func (c *Client) getToken() (string, []ExitNode, string, error) {
	// Parse the base URL to ensure we have the correct hostname
	baseURL, err := url.Parse(c.baseURL)
	if err != nil {
		return "", nil, "", fmt.Errorf("failed to parse base URL: %w", err)
	}

	// Ensure we have the base URL without trailing slashes
	baseEndpoint := strings.TrimRight(baseURL.String(), "/")

	var tlsConfig *tls.Config = nil

	// Use new TLS configuration method
	if c.tlsConfig.ClientCertFile != "" || c.tlsConfig.ClientKeyFile != "" || len(c.tlsConfig.CAFiles) > 0 || c.tlsConfig.PKCS12File != "" {
		tlsConfig, err = c.setupTLS()
		if err != nil {
			return "", nil, "", fmt.Errorf("failed to setup TLS configuration: %w", err)
		}
	}

	// Check for environment variable to skip TLS verification
	if os.Getenv("SKIP_TLS_VERIFY") == "true" {
		if tlsConfig == nil {
			tlsConfig = &tls.Config{}
		}
		tlsConfig.InsecureSkipVerify = true
		logger.Debug("websocket: TLS certificate verification disabled via SKIP_TLS_VERIFY environment variable")
	}

	tokenData := map[string]interface{}{
		"olmId":     c.config.ID,
		"secret":    c.config.Secret,
		"userToken": c.config.UserToken,
		"orgId":     c.config.OrgID,
	}
	jsonData, err := json.Marshal(tokenData)

	if err != nil {
		return "", nil, "", fmt.Errorf("failed to marshal token request data: %w", err)
	}

	// Create a new request
	req, err := http.NewRequest(
		"POST",
		baseEndpoint+"/api/v1/auth/"+c.clientType+"/get-token",
		bytes.NewBuffer(jsonData),
	)
	if err != nil {
		return "", nil, "", fmt.Errorf("failed to create request: %w", err)
	}

	// Set headers
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", "x-csrf-protection")
	req.Header.Set("User-Agent", userAgent)

	// The body has the secret and user token, so it is not logged
	logger.Debug("websocket: Requesting token from %s", req.URL.String())

	// Make the request
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = c.dialContext
	if tlsConfig != nil {
		transport.TLSClientConfig = tlsConfig
	}
	client := &http.Client{Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, "", fmt.Errorf("failed to request new token: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		logger.Error("websocket: Failed to get token with status code: %d, body: %s", resp.StatusCode, string(body))

		// Return AuthError for 401/403 status codes
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", nil, "", &AuthError{
				StatusCode: resp.StatusCode,
				Message:    string(body),
			}
		}

		// For other errors (5xx, network issues, etc.), return regular error
		return "", nil, "", fmt.Errorf("failed to get token with status code: %d, body: %s", resp.StatusCode, string(body))
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		logger.Error("websocket: Failed to decode token response.")
		return "", nil, "", fmt.Errorf("failed to decode token response: %w", err)
	}

	if !tokenResp.Success {
		return "", nil, "", fmt.Errorf("failed to get token: %s", tokenResp.Message)
	}

	if tokenResp.Data.Token == "" {
		return "", nil, "", fmt.Errorf("received empty token from server")
	}

	logger.Debug("websocket: Received token")

	return tokenResp.Data.Token, tokenResp.Data.ExitNodes, tokenResp.Data.ServerVersion, nil
}

// errDialAbandoned means Reconnect stopped a dial that was in progress.
var errDialAbandoned = errors.New("dial abandoned because the network changed")

func (c *Client) connectWithRetry() {
	for {
		select {
		case <-c.done:
			return
		default:
			err := c.establishConnection()
			if err != nil {
				// Check if this is an auth error (401/403)
				var authErr *AuthError
				if errors.As(err, &authErr) {
					logger.Error("Authentication failed: %v. Terminating tunnel and retrying...", authErr)
					// Trigger auth error callback if set (this should terminate the tunnel)
					if c.onAuthError != nil {
						c.onAuthError(authErr.StatusCode, authErr.Message)
					}
					// Continue retrying after auth error
					time.Sleep(c.reconnectInterval)
					continue
				}
				if errors.Is(err, errDialAbandoned) {
					logger.Info("websocket: Connecting again because the network changed")
					continue
				}
				// For other errors (5xx, network issues), continue retrying
				logger.Error("websocket: Failed to connect: %v. Retrying in %v...", err, c.reconnectInterval)
				time.Sleep(c.reconnectInterval)
				continue
			}
			return
		}
	}
}

func (c *Client) establishConnection() error {
	// Get token for authentication - reuse cached token unless forced to get new one
	c.tokenMux.Lock()
	needNewToken := c.token == "" || c.forceNewToken
	if needNewToken {
		token, exitNodes, serverVersion, err := c.getToken()
		if err != nil {
			c.tokenMux.Unlock()
			return fmt.Errorf("failed to get token: %w", err)
		}
		c.token = token
		c.exitNodes = exitNodes
		c.serverVersion = serverVersion
		c.forceNewToken = false

		if c.onTokenUpdate != nil {
			c.onTokenUpdate(token, exitNodes)
		}
	}
	token := c.token
	c.tokenMux.Unlock()

	// Parse the base URL to determine protocol and hostname
	baseURL, err := url.Parse(c.baseURL)
	if err != nil {
		return fmt.Errorf("failed to parse base URL: %w", err)
	}

	// Determine WebSocket protocol based on HTTP protocol
	wsProtocol := "wss"
	if baseURL.Scheme == "http" {
		wsProtocol = "ws"
	}

	// Create WebSocket URL
	wsURL := fmt.Sprintf("%s://%s/api/v1/ws", wsProtocol, baseURL.Host)
	u, err := url.Parse(wsURL)
	if err != nil {
		return fmt.Errorf("failed to parse WebSocket URL: %w", err)
	}

	// Add token to query parameters
	q := u.Query()
	q.Set("token", token)
	q.Set("clientType", c.clientType)
	if c.config.UserToken != "" {
		q.Set("userToken", c.config.UserToken)
	}
	u.RawQuery = q.Encode()

	// Connect to WebSocket. Copy DefaultDialer rather than mutating the
	// shared global.
	dialerCopy := *websocket.DefaultDialer
	dialer := &dialerCopy

	// Use new TLS configuration method
	if c.tlsConfig.ClientCertFile != "" || c.tlsConfig.ClientKeyFile != "" || len(c.tlsConfig.CAFiles) > 0 || c.tlsConfig.PKCS12File != "" {
		logger.Info("websocket: Setting up TLS configuration for WebSocket connection")
		tlsConfig, err := c.setupTLS()
		if err != nil {
			return fmt.Errorf("failed to setup TLS configuration: %w", err)
		}
		dialer.TLSClientConfig = tlsConfig
	}

	// Check for environment variable to skip TLS verification for WebSocket connection
	if os.Getenv("SKIP_TLS_VERIFY") == "true" {
		if dialer.TLSClientConfig == nil {
			dialer.TLSClientConfig = &tls.Config{}
		}
		dialer.TLSClientConfig.InsecureSkipVerify = true
		logger.Debug("websocket: WebSocket TLS certificate verification disabled via SKIP_TLS_VERIFY environment variable")
	}

	headers := http.Header{}
	headers.Set("User-Agent", userAgent)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Once connected, the dialer no longer looks at ctx while it waits for the handshake,
	// so close the connection under it.
	stopClosing := func() bool { return true }
	dialer.NetDialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		netConn, err := c.dialContext(dialCtx, network, addr)
		if err == nil {
			stopClosing = context.AfterFunc(ctx, func() { netConn.Close() })
		}
		return netConn, err
	}
	c.setCancelDial(cancel)
	conn, resp, err := dialer.DialContext(ctx, u.String(), headers)
	c.setCancelDial(nil)
	stopClosing()
	if err != nil {
		if ctx.Err() != nil {
			return errDialAbandoned
		}
		// Check if this is an unauthorized error (401)
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			logger.Error("websocket: WebSocket connection rejected with 401 Unauthorized")
			// Force getting a new token on next reconnect attempt
			c.tokenMux.Lock()
			c.forceNewToken = true
			c.tokenMux.Unlock()
			return &AuthError{
				StatusCode: http.StatusUnauthorized,
				Message:    "WebSocket connection unauthorized",
			}
		}
		return fmt.Errorf("failed to connect to WebSocket: %w", err)
	}

	c.setConn(conn)
	c.setConnected(true)

	// Arm a read deadline and refresh it whenever a pong arrives. Combined with
	// the protocol-level ping sent alongside the app-level one in sendPing,
	// this detects a dead or half-open connection (e.g. the route disappearing
	// on sleep/resume, or total packet loss) that a write-side check alone
	// misses: small periodic pings fit in the kernel send buffer and keep
	// "succeeding" even when nothing is actually reaching the peer.
	_ = conn.SetReadDeadline(time.Now().Add(c.pongWait))
	conn.SetPongHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(c.pongWait))
		return nil
	})

	// Note: ping monitor is NOT started here - it will be started when
	// StartPingMonitor() is called after registration completes

	// Start the read pump with disconnect detection, bound to this specific
	// connection instance (not the mutable c.conn field) so it can never be
	// made to read a connection other than the one it was spawned for.
	go c.readPumpWithDisconnectDetection(conn)

	if c.onConnect != nil {
		if err := c.onConnect(); err != nil {
			logger.Error("websocket: OnConnect callback failed: %v", err)
		}
	}

	return nil
}

// setupTLS configures TLS based on the TLS configuration
func (c *Client) setupTLS() (*tls.Config, error) {
	tlsConfig := &tls.Config{}

	// Handle new separate certificate configuration
	if c.tlsConfig.ClientCertFile != "" && c.tlsConfig.ClientKeyFile != "" {
		logger.Info("websocket: Loading separate certificate files for mTLS")
		logger.Debug("websocket: Client cert: %s", c.tlsConfig.ClientCertFile)
		logger.Debug("websocket: Client key: %s", c.tlsConfig.ClientKeyFile)

		// Load client certificate and key
		cert, err := tls.LoadX509KeyPair(c.tlsConfig.ClientCertFile, c.tlsConfig.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load client certificate pair: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}

		// Load CA certificates for remote validation if specified
		if len(c.tlsConfig.CAFiles) > 0 {
			logger.Debug("websocket: Loading CA certificates: %v", c.tlsConfig.CAFiles)
			caCertPool := x509.NewCertPool()
			for _, caFile := range c.tlsConfig.CAFiles {
				caCert, err := os.ReadFile(caFile)
				if err != nil {
					return nil, fmt.Errorf("failed to read CA file %s: %w", caFile, err)
				}

				// Try to parse as PEM first, then DER
				if !caCertPool.AppendCertsFromPEM(caCert) {
					// If PEM parsing failed, try DER
					cert, err := x509.ParseCertificate(caCert)
					if err != nil {
						return nil, fmt.Errorf("failed to parse CA certificate from %s: %w", caFile, err)
					}
					caCertPool.AddCert(cert)
				}
			}
			tlsConfig.RootCAs = caCertPool
		}

		return tlsConfig, nil
	}

	// Fallback to existing PKCS12 implementation for backward compatibility
	if c.tlsConfig.PKCS12File != "" {
		logger.Info("websocket: Loading PKCS12 certificate for mTLS (deprecated)")
		return c.setupPKCS12TLS()
	}

	// Legacy fallback using config.TlsClientCert
	if c.config.TlsClientCert != "" {
		logger.Info("websocket: Loading legacy PKCS12 certificate for mTLS (deprecated)")
		return loadClientCertificate(c.config.TlsClientCert)
	}

	return nil, nil
}

// setupPKCS12TLS loads TLS configuration from PKCS12 file
func (c *Client) setupPKCS12TLS() (*tls.Config, error) {
	return loadClientCertificate(c.tlsConfig.PKCS12File)
}

// sendPing sends a single ping message
func (c *Client) sendPing() {
	conn := c.getConn()
	if c.isDisconnected || conn == nil {
		return
	}
	// Skip ping if a message is currently being processed
	c.processingMux.RLock()
	isProcessing := c.processingMessage
	c.processingMux.RUnlock()
	if isProcessing {
		logger.Debug("websocket: Skipping ping, message is being processed")
		return
	}
	// Send application-level ping with config version
	c.configVersionMux.RLock()
	configVersion := c.configVersion
	c.configVersionMux.RUnlock()

	pingData := map[string]any{
		"timestamp": time.Now().Unix(),
		"userToken": c.config.UserToken,
	}
	if c.getPingData != nil {
		for k, v := range c.getPingData() {
			pingData[k] = v
		}
	}

	pingMsg := WSMessage{
		Type:          "olm/ping",
		Data:          pingData,
		ConfigVersion: configVersion,
	}

	logger.Debug("websocket: Sending ping: %+v", redactSecrets(pingData))

	c.writeMux.Lock()
	err := conn.SetWriteDeadline(time.Now().Add(writeDeadline))
	if err == nil {
		err = conn.WriteJSON(pingMsg)
	}
	if err == nil {
		// Protocol-level ping: a standards-compliant server replies with a
		// PONG, which refreshes the read deadline via SetPongHandler. This is
		// what actually detects a half-open connection where writes still
		// "succeed" (buffered by the kernel) but nothing is reaching the peer.
		_ = conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeDeadline))
	}
	c.writeMux.Unlock()
	if err != nil {
		// Check if we're shutting down before logging error and reconnecting
		select {
		case <-c.done:
			// Expected during shutdown
			return
		default:
			logger.Error("websocket: Ping failed: %v", err)
			c.reconnect(conn)
			return
		}
	}
}

// PingNow sends a single ping immediately instead of waiting for the next
// scheduled tick of pingMonitor - useful as a fast liveness probe (e.g. right
// after a host wake from sleep) so a live connection confirms itself in one
// round trip and a dead one starts reconnecting immediately, rather than
// waiting for the earlier of the next scheduled ping or the read deadline to
// expire. Safe to call at any time, including before the ping monitor has
// started or while disconnected (sendPing is a no-op in that case). Runs
// asynchronously since sendPing can block up to writeDeadline.
func (c *Client) PingNow() {
	if c == nil {
		return
	}
	go c.sendPing()
}

// pingMonitor sends pings at a short interval and triggers reconnect on failure
func (c *Client) pingMonitor() {
	ticker := time.NewTicker(c.pingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case <-c.pingDone:
			return
		case <-ticker.C:
			c.sendPing()
		}
	}
}

// StartPingMonitor starts the ping monitor goroutine.
// This should be called after the client is registered and connected.
// It is safe to call multiple times - only the first call will start the monitor.
func (c *Client) StartPingMonitor() {
	if c == nil {
		return
	}

	c.pingStartedMux.Lock()
	defer c.pingStartedMux.Unlock()

	if c.pingStarted {
		return
	}
	c.pingStarted = true

	// Create a new pingDone channel for this ping monitor instance
	c.pingDone = make(chan struct{})

	// Send an initial ping immediately
	go func() {
		c.sendPing()
		c.pingMonitor()
	}()
}

// stopPingMonitor stops the ping monitor goroutine if it's running.
func (c *Client) stopPingMonitor() {
	c.pingStartedMux.Lock()
	defer c.pingStartedMux.Unlock()

	if !c.pingStarted {
		return
	}

	// Close the pingDone channel to stop the monitor
	close(c.pingDone)
	c.pingStarted = false
}

// GetConfigVersion returns the current config version
func (c *Client) GetConfigVersion() int {
	c.configVersionMux.RLock()
	defer c.configVersionMux.RUnlock()
	return c.configVersion
}

// setConfigVersion updates the config version if the new version is higher
func (c *Client) setConfigVersion(version int) {
	c.configVersionMux.Lock()
	defer c.configVersionMux.Unlock()
	logger.Debug("websocket: setting config version to %d", version)
	c.configVersion = version
}

// readPumpWithDisconnectDetection reads messages and triggers reconnect on
// error. conn is the specific connection instance this pump was spawned for
// (captured at spawn time, not re-read from c.conn) so that a concurrent
// reconnect swapping or clearing c.conn can never cause this loop to read
// through a nil or unrelated connection.
func (c *Client) readPumpWithDisconnectDetection(conn *websocket.Conn) {
	defer func() {
		conn.Close()
		// Only attempt reconnect if we're not shutting down
		select {
		case <-c.done:
			// Shutting down, don't reconnect
			return
		default:
			c.reconnect(conn)
		}
	}()

	for {
		select {
		case <-c.done:
			return
		default:
			messageType, p, err := conn.ReadMessage()
			if err == nil {
				// Any inbound traffic means the peer is alive — extend the
				// read deadline (also covers servers that answer the
				// app-level "olm/ping" with a message rather than a
				// protocol pong).
				_ = conn.SetReadDeadline(time.Now().Add(c.pongWait))
			}
			if err != nil {
				// Check if we're shutting down or explicitly disconnected before logging error
				select {
				case <-c.done:
					// Expected during shutdown, don't log as error
					logger.Debug("websocket: connection closed during shutdown")
					return
				default:
					// Check if explicitly disconnected
					if c.isDisconnected {
						logger.Debug("websocket:  connection closed: client was explicitly disconnected")
						return
					}

					// Unexpected error during normal operation
					if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure, websocket.CloseNormalClosure) {
						logger.Error("websocket: read error: %v", err)
					} else {
						logger.Debug("websocket: connection closed: %v", err)
					}
					return // triggers reconnect via defer
				}
			}

			// Decompress binary frames (gzip-compressed JSON)
			var data []byte
			if messageType == websocket.BinaryMessage {
				gr, gzErr := gzip.NewReader(bytes.NewReader(p))
				if gzErr != nil {
					logger.Error("websocket: failed to create gzip reader: %v", gzErr)
					continue
				}
				data, gzErr = io.ReadAll(gr)
				gr.Close()
				if gzErr != nil {
					logger.Error("websocket: failed to decompress message: %v", gzErr)
					continue
				}
			} else {
				data = p
			}

			var msg WSMessage
			if err = json.Unmarshal(data, &msg); err != nil {
				logger.Error("websocket: failed to parse message: %v", err)
				continue
			}

			// Update config version from incoming message
			c.setConfigVersion(msg.ConfigVersion)

			c.handlersMux.RLock()
			if handler, ok := c.handlers[msg.Type]; ok {
				// Mark that we're processing a message
				c.processingMux.Lock()
				c.processingMessage = true
				c.processingMux.Unlock()
				c.processingWg.Add(1)

				handler(msg)

				// Mark that we're done processing
				c.processingWg.Done()
				c.processingMux.Lock()
				c.processingMessage = false
				c.processingMux.Unlock()
			}
			c.handlersMux.RUnlock()
		}
	}
}

// reconnect tears down old and starts a fresh connectWithRetry loop
func (c *Client) reconnect(old *websocket.Conn) {
	if !c.clearConnIfCurrent(old) {
		return
	}

	c.setConnected(false)
	if old != nil {
		old.Close()
	}

	// Don't reconnect if explicitly disconnected
	if c.isDisconnected {
		logger.Debug("websocket: websocket: Not reconnecting: client was explicitly disconnected")
		return
	}

	// Only reconnect if we're not shutting down
	select {
	case <-c.done:
		return
	default:
		go c.connectWithRetry()
	}
}

// Reconnect replaces the connection with a new one right away. Call it when the network
// changes: the old connection still uses the previous network's address, and would
// otherwise only be noticed as dead when its read deadline passes.
func (c *Client) Reconnect() {
	if c == nil || c.isDisconnected {
		return
	}

	c.connMux.Lock()
	conn := c.conn
	cancelDial := c.cancelDial
	c.connMux.Unlock()

	if conn != nil {
		logger.Info("websocket: Reconnecting because the network changed")
		c.reconnect(conn)
	} else if cancelDial != nil {
		// Already connecting, but maybe over the previous network. The retry loop dials again.
		cancelDial()
	}
}

func (c *Client) setCancelDial(cancel context.CancelFunc) {
	c.connMux.Lock()
	defer c.connMux.Unlock()
	c.cancelDial = cancel
}

func (c *Client) setConnected(status bool) {
	c.reconnectMux.Lock()
	defer c.reconnectMux.Unlock()
	c.isConnected = status
}

// LoadClientCertificate Helper method to load client certificates (PKCS12 format)
func loadClientCertificate(p12Path string) (*tls.Config, error) {
	logger.Info("websocket: Loading tls-client-cert %s", p12Path)
	// Read the PKCS12 file
	p12Data, err := os.ReadFile(p12Path)
	if err != nil {
		return nil, fmt.Errorf("failed to read PKCS12 file: %w", err)
	}

	// Parse PKCS12 with empty password for non-encrypted files
	privateKey, certificate, caCerts, err := pkcs12.DecodeChain(p12Data, "")
	if err != nil {
		return nil, fmt.Errorf("failed to decode PKCS12: %w", err)
	}

	// Create certificate
	cert := tls.Certificate{
		Certificate: [][]byte{certificate.Raw},
		PrivateKey:  privateKey,
	}

	// Optional: Add CA certificates if present
	rootCAs, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("failed to load system cert pool: %w", err)
	}
	if len(caCerts) > 0 {
		for _, caCert := range caCerts {
			rootCAs.AddCert(caCert)
		}
	}

	// Create TLS configuration
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      rootCAs,
	}, nil
}
