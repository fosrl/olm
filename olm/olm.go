package olm

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/clients/permissions"
	"github.com/fosrl/newt/exitnode"
	"github.com/fosrl/newt/holepunch"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/network"
	"github.com/fosrl/newt/util"
	"github.com/fosrl/olm/aigov"
	"github.com/fosrl/olm/api"
	"github.com/fosrl/olm/blockpage"
	olmDevice "github.com/fosrl/olm/device"
	"github.com/fosrl/olm/dns"
	dnsOverride "github.com/fosrl/olm/dns/override"
	"github.com/fosrl/olm/peers"
	"github.com/fosrl/olm/peers/monitor"
	"github.com/fosrl/olm/subnetrouter"
	"github.com/fosrl/olm/websocket"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Olm struct {
	privateKey wgtypes.Key
	logFile    *os.File

	registered    bool
	tunnelRunning bool

	uapiListener net.Listener
	dev          *device.Device
	tdev         tun.Device
	middleDev    *olmDevice.MiddleDevice
	sharedBind   *bind.SharedBind

	dnsProxy   *dns.DNSProxy
	dnsMonitor *dns.SystemDNSMonitor
	// blocklist is the latest DNS blocklist pushed by the server (nil when none).
	// It is kept here, not just on the proxy, because it can arrive before the
	// proxy exists and is applied to it once it does. blocklistSeq orders pushes
	// so a slow decode of an older one can't overwrite a newer one.
	blocklistMu sync.Mutex
	blocklist   *dns.Blocklist
	// queryLogEnabled is whether the server wants DNS queries reported.
	queryLogEnabled bool
	blocklistSeq    atomic.Uint64
	// pageBlocklist holds the blocked domains that get the block page at
	// pageURL instead of a failed lookup. Guarded by blocklistMu.
	pageBlocklist *dns.Blocklist
	pageURL       string
	// allowBlocklist holds allowed domains that override both lists above.
	// Guarded by blocklistMu.
	allowBlocklist *dns.Blocklist
	// blockPage owns this device's block page CA, created on first use.
	// blockPageServer serves the redirect to the block page on
	// blockPageProxy's address. Guarded by blockPageMu, which can be held for
	// seconds while the CA is added to the trust store; never take
	// blocklistMu while holding it.
	blockPageMu      sync.Mutex
	blockPage        *blockpage.Manager
	blockPageServer  *blockpage.Server
	blockPageProxy   *dns.DNSProxy
	blockPageLastErr string
	// aiPolicy is the latest AI governance policy (nil when none) and
	// aiHandler the proxy that enforces it, created on first use and kept
	// for the life of the Olm. Guarded by aiMu.
	aiMu        sync.Mutex
	aiPolicy    *aigov.Policy
	aiHandler   *aigov.Handler
	aiLogEvents bool
	// pendingSystemDNS holds a SetSystemDNS report received before dnsMonitor exists
	// (e.g. Android/iOS push a value while the tunnel is still starting up), so it
	// isn't silently dropped. Drained into dnsMonitor as soon as StartTunnel creates it.
	pendingSystemDNSMu sync.Mutex
	pendingSystemDNS   []string
	apiServer          *api.API
	websocket          *websocket.Client
	holePunchManager   *holepunch.Manager
	peerManager        *peers.PeerManager
	peerManagerMu      sync.RWMutex

	// exitNode tracks the currently connected exit node peer, if any. It lives on a
	// secondary address on the same interface/WireGuard device as the site peers.
	exitNode   *ExitNodeConfig
	exitNodeMu sync.Mutex
	// exitNodeResolvedEndpoint is the exit node's WireGuard endpoint (already
	// DNS-resolved to "ip:port") as of the last successful connectExitNode
	// call, kept alongside exitNode purely so removeExitNodePeerLocked can
	// unregister the exact same gateway bypass-route target it registered -
	// see connectExitNode's AddGatewayBypassEndpoint call. Guarded by exitNodeMu.
	exitNodeResolvedEndpoint string

	// hpBypassEndpoints tracks the "host:relayPort" endpoints currently
	// registered as gateway bypass targets for hole-punch exit nodes (STUN-like
	// probing, distinct from a connected exit node's own WireGuard peer above) -
	// diffed against each OnTokenUpdate so stale entries are unregistered and
	// new ones protected while gateway mode is active.
	hpBypassEndpoints map[string]bool
	hpBypassMu        sync.Mutex

	// dnsBypassEndpoints tracks the "host:port" upstream DNS servers (see
	// TunnelConfig.UpstreamDNS / dns.DNSProxy's upstreamDNS - the DNS proxy's
	// primary/secondary real resolvers) currently registered as gateway bypass
	// targets, so the proxy's own outbound DNS queries aren't captured by the
	// gateway default-route-equivalent and end up looping back through the
	// tunnel. Diffed against every update - the initial value in StartTunnel, a
	// live server-pushed DNS config override, or system DNS detection/
	// SetSystemDNS - so stale entries are unregistered and new ones protected
	// while gateway mode is active. Mirrors hpBypassEndpoints.
	dnsBypassEndpoints map[string]bool
	dnsBypassMu        sync.Mutex

	// controlBypassEndpoints tracks the Pangolin server (control-plane) IPs
	// currently registered as gateway bypass targets: every IPv4 address the
	// server host resolved to on the websocket client's most recent dial (see
	// websocket.Client.OnDialTargets). Replaced on every dial, before any
	// packet is sent, so the websocket and token requests are never captured
	// by the gateway default-route-equivalent - including after the server's
	// DNS record changes. Mirrors hpBypassEndpoints.
	controlBypassEndpoints map[string]bool
	controlBypassMu        sync.Mutex

	// physicalBind* keep the shared UDP socket pinned to the physical
	// default-route interface where the platform supports it (see
	// physical_bind.go). Guarded by physicalBindMu.
	physicalBindMu     sync.Mutex
	physicalBindCancel context.CancelFunc
	physicalBindPin    interfacePin

	// endpointFamily* run the watcher that picks exit node addresses again
	// when the host's address families change (see endpoint_family.go).
	// endpointRefreshMu serializes the refreshes themselves.
	endpointFamilyMu     sync.Mutex
	endpointFamilyCancel context.CancelFunc
	lastFamilies         util.Families
	endpointRefreshMu    sync.Mutex

	// primaryTunnelIP is the site tunnel's own address (wgData.TunnelIP), set once
	// per connect in handleConnect. It's the interface's first/primary address -
	// on macOS/iOS NetworkExtension, an unbound outbound socket's source gets
	// stamped with this address by default even when the traffic should use an
	// exit node's secondary address instead (see connectExitNode's NAT setup),
	// and inbound replies need to be translated back to it for the OS to match
	// them to the socket that's waiting.
	primaryTunnelIP netip.Addr
	// Power mode management
	currentPowerMode string
	powerModeMu      sync.Mutex
	wakeUpTimer      *time.Timer
	wakeUpDebounce   time.Duration

	olmCtx       context.Context
	tunnelCancel context.CancelFunc

	olmConfig    OlmConfig
	tunnelConfig TunnelConfig
	// startConfig is the config the tunnel was last started with, before olm
	// filled in detected DNS servers and the real interface name. Restarts
	// and org switches start from it so detected values are not mistaken for
	// configured ones.
	startConfig TunnelConfig

	// Metadata to send alongside pings
	fingerprint map[string]any
	postures    map[string]any
	metaMu      sync.Mutex

	stopRegister   func()
	updateRegister func(newData any)

	// Exit node ping dance, run before registration so the server can pick
	// the best exit node (mirrors newt's newt/ping/request flow).
	stopPingRequest    func()
	pendingPingChainId string

	stopPeerSends   map[string]peerSender
	stopPeerInits   map[string]func()
	jitPendingSites map[int]string // siteId -> chainId for in-flight JIT requests
	peerSendMu      sync.Mutex

	// peerAddBatch sends the olm/wg/server/peer/add requests a sync makes for
	// new sites, as one message per burst instead of one retrying sender per
	// site. Created with the websocket client in StartTunnel.
	peerAddBatch *monitor.SiteBatchSender

	// exitNodeRotationMu serializes setSiteExitNode, which reads the hole punch
	// rotation and then changes it.
	exitNodeRotationMu sync.Mutex

	// Hole punch triggers are coalesced (see triggerHolePunch).
	holePunchTriggerMu      sync.Mutex
	holePunchTriggerRunning bool
	holePunchTriggerAgain   bool

	// WaitGroup to track tunnel lifecycle
	tunnelWg sync.WaitGroup

	// External DNS watchdog process (spawned after DNS override is installed).
	// nil when no watchdog is running.
	dnsWatchdogCmd *exec.Cmd
}

// getPeerManager safely returns the current peerManager under a read-lock.
// Callers must check the returned value for nil before using it.
func (o *Olm) getPeerManager() *peers.PeerManager {
	o.peerManagerMu.RLock()
	pm := o.peerManager
	o.peerManagerMu.RUnlock()
	return pm
}

// initTunnelInfo creates the shared UDP socket and holepunch manager.
// This is used during initial tunnel setup and when switching organizations.
func (o *Olm) initTunnelInfo(clientID string) error {
	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		logger.Error("Failed to generate private key: %v", err)
		return err
	}

	o.privateKey = privateKey

	sourcePort, err := util.FindAvailableUDPPort(49152, 65535)
	if err != nil {
		return fmt.Errorf("failed to find available UDP port: %w", err)
	}

	localAddr := &net.UDPAddr{
		Port: int(sourcePort),
		IP:   net.IPv4zero,
	}

	udpConn, err := net.ListenUDP(sharedBindNetwork(), localAddr)
	if err != nil {
		return fmt.Errorf("failed to create UDP socket: %w", err)
	}

	// Pin before anything is sent so no packet can be routed into the tunnel.
	o.pinToPhysicalInterface(o.tunnelConfig.InterfaceName, udpConn)

	sharedBind, err := bind.New(udpConn)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("failed to create shared bind: %w", err)
	}

	o.addIPv6Socket(sharedBind)

	o.sharedBind = sharedBind
	o.startPhysicalBindWatcher(sharedBind, o.tunnelConfig.InterfaceName)
	o.startEndpointFamilyWatcher()

	// Add a reference for the hole punch senders (creator already has one reference for WireGuard)
	sharedBind.AddRef()

	logger.Info("Created shared UDP socket on port %d (refcount: %d)", sourcePort, sharedBind.GetRefCount())

	// Create the holepunch manager
	o.holePunchManager = holepunch.NewManager(sharedBind, clientID, "olm", privateKey.PublicKey().String(), o.tunnelConfig.PublicDNS)

	// A user-disabled hole punch must fully suppress outbound hole punch
	// packets, not just change what's reported to the server as "relay" (see
	// SetEnabled's doc comment and https://github.com/fosrl/olm/issues/134).
	o.holePunchManager.SetEnabled(o.tunnelConfig.Holepunch)
	o.holePunchManager.SetTCPRelay(!o.tunnelConfig.DisableTCPRelay, o.tcpRelayDialer(o.tunnelConfig.InterfaceName))
	o.apiServer.SetUDPBlockedProvider(o.holePunchManager.UDPBlocked)

	return nil
}

// generateChainId generates a random chain ID for tracking peer sender lifecycles.
func generateChainId() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func Init(ctx context.Context, config OlmConfig) (*Olm, error) {
	logger.GetLogger().SetLevel(util.ParseLogLevel(config.LogLevel))

	// Start pprof server if enabled
	if config.PprofAddr != "" {
		go func() {
			logger.Info("Starting pprof server on %s", config.PprofAddr)
			if err := http.ListenAndServe(config.PprofAddr, nil); err != nil {
				logger.Error("Failed to start pprof server: %v", err)
			}
		}()
	}

	var logFile *os.File
	if config.LogFilePath != "" {
		file, err := os.OpenFile(config.LogFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			logger.Fatal("Failed to open log file: %v", err)
			return nil, err
		}

		logger.SetOutput(file)
		logFile = file
	}

	if config.WakeUpDebounce == 0 {
		config.WakeUpDebounce = 3 * time.Second
	}

	logger.Debug("Checking permissions for native interface")
	err := permissions.CheckNativeInterfacePermissions()
	if err != nil {
		logger.Fatal("Insufficient permissions to create native TUN interface: %v", err)
		return nil, err
	}

	var apiServer *api.API
	if config.HTTPAddr != "" {
		apiServer = api.NewAPI(config.HTTPAddr)
	} else if config.SocketPath != "" {
		apiServer = api.NewAPISocket(config.SocketPath)
	} else {
		// this is so is not null but it cant be started without either the socket path or http addr
		apiServer = api.NewAPIStub()
	}

	apiServer.SetVersion(config.Version)
	apiServer.SetAgent(config.Agent)

	config.OlmVersion = resolveOlmVersion(config)

	ua := "olm"
	if v := config.OlmVersion; v != "" {
		ua += "/" + v
	} else if config.Version != "" {
		ua += "/" + config.Version
	}
	websocket.SetUserAgent(ua)

	newOlm := &Olm{
		logFile:                logFile,
		olmCtx:                 ctx,
		apiServer:              apiServer,
		olmConfig:              config,
		stopPeerSends:          make(map[string]peerSender),
		stopPeerInits:          make(map[string]func()),
		jitPendingSites:        make(map[int]string),
		hpBypassEndpoints:      make(map[string]bool),
		controlBypassEndpoints: make(map[string]bool),
	}

	newOlm.registerAPICallbacks()

	return newOlm, nil
}

func (o *Olm) registerAPICallbacks() {
	o.apiServer.SetHandlers(
		// onConnect
		func(req api.ConnectionRequest) error {
			logger.Info("Received connection request via HTTP: id=%s, endpoint=%s", req.ID, req.Endpoint)

			tunnelConfig := TunnelConfig{
				Endpoint:                          req.Endpoint,
				ID:                                req.ID,
				Secret:                            req.Secret,
				UserToken:                         req.UserToken,
				MTU:                               req.MTU,
				DNS:                               req.DNS,
				UpstreamDNS:                       req.UpstreamDNS,
				InterfaceName:                     req.InterfaceName,
				Holepunch:                         req.Holepunch,
				TlsClientCert:                     req.TlsClientCert,
				OrgID:                             req.OrgID,
				MatchDomains:                      req.MatchDomains,
				SubnetRouter:                      req.SubnetRouter,
				DisableRoutesAndAliasesOnExitNode: req.DisableRoutesAndAliasesOnExitNode,
				GatewaySiteIds:                    req.GatewaySiteIds,
				GatewaySiteResourceId:             req.GatewaySiteResourceId,
			}

			var err error
			// Parse ping interval
			if req.PingInterval != "" {
				tunnelConfig.PingIntervalDuration, err = time.ParseDuration(req.PingInterval)
				if err != nil {
					logger.Warn("Invalid PING_INTERVAL value: %s, using default 3 seconds", req.PingInterval)
					tunnelConfig.PingIntervalDuration = 3 * time.Second
				}
			} else {
				tunnelConfig.PingIntervalDuration = 3 * time.Second
			}
			// Parse ping timeout
			if req.PingTimeout != "" {
				tunnelConfig.PingTimeoutDuration, err = time.ParseDuration(req.PingTimeout)
				if err != nil {
					logger.Warn("Invalid PING_TIMEOUT value: %s, using default 5 seconds", req.PingTimeout)
					tunnelConfig.PingTimeoutDuration = 5 * time.Second
				}
			} else {
				tunnelConfig.PingTimeoutDuration = 5 * time.Second
			}
			if req.MTU == 0 {
				tunnelConfig.MTU = 1420
			}
			if req.DNS == "" {
				tunnelConfig.DNS = "8.8.8.8"
			}
			// DNSProxyIP has no default - it must be provided if DNS proxy is desired
			// UpstreamDNS defaults to 8.8.8.8 if not provided
			if len(req.UpstreamDNS) == 0 {
				tunnelConfig.UpstreamDNS = []string{"8.8.8.8:53"}
			}
			if req.InterfaceName == "" {
				tunnelConfig.InterfaceName = "olm"
			}

			// Start the tunnel process with the new credentials
			if tunnelConfig.ID != "" && tunnelConfig.Secret != "" && tunnelConfig.Endpoint != "" {
				logger.Info("Starting tunnel with new credentials")
				go o.StartTunnel(tunnelConfig)
			}

			return nil
		},
		// onSwitchOrg
		func(req api.SwitchOrgRequest) error {
			logger.Info("Received switch organization request via HTTP: orgID=%s", req.OrgID)
			return o.SwitchOrg(req.OrgID)
		},
		// onMetadataChange
		func(req api.MetadataChangeRequest) error {
			logger.Info("Received change metadata request via API")

			if req.Fingerprint != nil {
				o.SetFingerprint(req.Fingerprint)
			}

			if req.Postures != nil {
				o.SetPostures(req.Postures)
			}

			return nil
		},
		// onDisconnect
		func() error {
			logger.Info("Processing disconnect request via API")
			return o.StopTunnel()
		},
		// onExit
		func() error {
			logger.Info("Processing shutdown request via API")
			o.Close()
			if o.olmConfig.OnExit != nil {
				o.olmConfig.OnExit()
			}
			return nil
		},
		// onRebind
		func() error {
			logger.Info("Processing rebind request via API")
			return o.RebindSocket()
		},
		// onPowerMode
		func(req api.PowerModeRequest) error {
			logger.Info("Processing power mode change request via API: mode=%s", req.Mode)
			return o.SetPowerMode(req.Mode)
		},
		func(req api.JITConnectionRequest) error {
			logger.Info("Processing JIT connect request via API: site=%s resource=%s", req.Site, req.Resource)

			chainId := generateChainId()
			o.peerSendMu.Lock()
			stopFunc, _ := o.websocket.SendMessageInterval("olm/wg/server/peer/init", map[string]interface{}{
				"siteId":     req.Site,
				"resourceId": req.Resource,
				"chainId":    chainId,
			}, 2*time.Second, 10)
			o.stopPeerInits[chainId] = stopFunc
			o.peerSendMu.Unlock()

			return nil
		},
		// onSelectGateway
		func(req api.GatewayRequest) error {
			logger.Info("Received select-gateway request via API: siteResourceId=%d siteIds=%v", req.SiteResourceId, req.SiteIds)
			return o.SelectGateway(req.SiteResourceId, req.SiteIds)
		},
		// onDisableGateway
		func() error {
			logger.Info("Received disable-gateway request via API")
			return o.DisableGateway()
		},
	)
}

// startDNSWatchdog launches an external watchdog process that will reset
// system DNS if this olm process dies before it can call
// RestoreDNSOverride. It is a no-op when the OlmConfig has no
// WatchdogSubcommand configured, or when the watchdog has already been
// started for this Olm instance.
func (o *Olm) startDNSWatchdog(interfaceName string) {
	if o.dnsWatchdogCmd != nil {
		return
	}
	if len(o.olmConfig.WatchdogSubcommand) == 0 {
		logger.Debug("DNS watchdog disabled (no WatchdogSubcommand configured)")
		return
	}

	executable := o.olmConfig.WatchdogExecutable
	if executable == "" {
		exe, err := os.Executable()
		if err != nil {
			logger.Warn("DNS watchdog: failed to resolve executable: %v", err)
			return
		}
		executable = exe
	}

	cmd, err := dnsOverride.SpawnWatchdog(dnsOverride.SpawnWatchdogConfig{
		Executable:    executable,
		Subcommand:    o.olmConfig.WatchdogSubcommand,
		InterfaceName: interfaceName,
		SocketPath:    o.olmConfig.SocketPath,
		LogFile:       o.olmConfig.WatchdogLogFile,
	})
	if err != nil {
		logger.Warn("DNS watchdog: spawn failed: %v", err)
		return
	}
	o.dnsWatchdogCmd = cmd
}

// stopDNSWatchdog stops any previously spawned DNS watchdog process.
// Safe to call when no watchdog was started.
func (o *Olm) stopDNSWatchdog() {
	if o.dnsWatchdogCmd == nil {
		return
	}
	dnsOverride.StopWatchdog(o.dnsWatchdogCmd)
	o.dnsWatchdogCmd = nil
}

func (o *Olm) StartTunnel(config TunnelConfig) {
	if o.tunnelRunning {
		logger.Info("Tunnel already running")
		return
	}

	// debug print out the whole config
	logger.Debug("Starting tunnel with config: %+v", config)

	o.tunnelRunning = true // Also set it here in case it is called externally
	o.tunnelConfig = config
	o.startConfig = config
	network.PreferLocalRoutes = config.PreferLocalRoutes

	// Determine whether the system DNS monitor should also manage UpstreamDNS.
	// If the caller did not provide an explicit UpstreamDNS (it was defaulted to
	// 8.8.8.8:53 by the API handler), we want the monitor to keep it updated
	// with whatever DNS the host network is currently using.
	upstreamFromConfig := len(config.UpstreamDNS) > 0 &&
		!(len(config.UpstreamDNS) == 1 && config.UpstreamDNS[0] == "8.8.8.8:53")
	if upstreamFromConfig {
		logger.Info("UpstreamDNS is statically configured (%v); automatic system DNS detection will only update PublicDNS, DNS forwarding will keep using the configured value even if it becomes unreachable on a new network", config.UpstreamDNS)
	}

	// Start the system DNS monitor. The callback fires synchronously once with
	// the initial values so that PublicDNS (and optionally UpstreamDNS) are
	// populated before the tunnel goroutine proceeds.
	o.dnsMonitor = dns.NewSystemDNSMonitor(0, func(servers []string) {
		if len(servers) == 0 {
			return
		}
		logger.Info("Applying system DNS: %v", servers)

		// PublicDNS must always reflect the physical-network DNS so that
		// WireGuard endpoint hostnames and hole-punch targets can be resolved
		// even after the system resolver has been overridden by olm.
		o.tunnelConfig.PublicDNS = servers
		if o.holePunchManager != nil {
			o.holePunchManager.SetPublicDNS(servers)
		}
		if pm := o.getPeerManager(); pm != nil {
			pm.SetPublicDNS(servers)
		}
		// Keep the DNS proxy's local-DNS fallback (used for MatchDomains
		// misses) in sync with the host's real system DNS servers.
		if o.dnsProxy != nil {
			o.dnsProxy.SetLocalDNS(servers)
		}

		// UpstreamDNS is updated only when the caller did not supply an
		// explicit value; dynamic updates keep the proxy forwarding to the
		// network's real resolver as the host moves between networks.
		if !upstreamFromConfig {
			o.tunnelConfig.UpstreamDNS = servers
			if o.dnsProxy != nil {
				o.dnsProxy.SetUpstreamDNS(servers)
			}
			o.updateDNSBypassEndpoints(servers)
		} else {
			logger.Debug("Not updating UpstreamDNS: statically configured to %v", config.UpstreamDNS)
		}
	})
	o.dnsMonitor.Start(o.olmCtx)

	// Apply any SetSystemDNS report that arrived before dnsMonitor existed (e.g. an
	// Android/iOS push that raced ahead of this goroutine).
	if pending := o.takePendingSystemDNS(); len(pending) > 0 {
		o.dnsMonitor.ReportExternal(pending)
	}

	// Fall back to hardcoded DNS if the system monitor could not detect any.
	if len(o.tunnelConfig.PublicDNS) == 0 {
		if o.tunnelConfig.DNS != "" {
			o.tunnelConfig.PublicDNS = []string{net.JoinHostPort(o.tunnelConfig.DNS, "53")}
		} else {
			o.tunnelConfig.PublicDNS = []string{"8.8.8.8:53"}
		}
	}
	if len(o.tunnelConfig.UpstreamDNS) == 0 {
		o.tunnelConfig.UpstreamDNS = []string{"8.8.8.8:53"}
	}
	// Register the startup upstream DNS servers as gateway bypass targets
	// regardless of how they were determined (statically configured, defaulted
	// above, or already applied from a dynamic detection callback a moment
	// ago) - the peer manager doesn't exist yet at this point, so this only
	// records intent; flushPendingDNSBypassEndpoints (called from
	// handleConnect) pushes it in once the peer manager is created.
	o.updateDNSBypassEndpoints(o.tunnelConfig.UpstreamDNS)

	// Reset terminated status when tunnel starts
	o.apiServer.SetTerminated(false)

	fingerprint := config.InitialFingerprint
	if fingerprint == nil {
		fingerprint = make(map[string]any)
	}

	postures := config.InitialPostures
	if postures == nil {
		postures = make(map[string]any)
	}

	o.SetFingerprint(fingerprint)
	o.SetPostures(postures)

	// Create a cancellable context for this tunnel process
	tunnelCtx, cancel := context.WithCancel(o.olmCtx)
	o.tunnelCancel = cancel

	var (
		err       error
		id        = config.ID
		secret    = config.Secret
		userToken = config.UserToken
	)

	o.tunnelConfig.InterfaceName = config.InterfaceName

	o.apiServer.SetOrgID(config.OrgID)

	// Create a new o.websocket client using the provided credentials
	o.websocket, err = websocket.NewClient(
		id,
		secret,
		userToken,
		config.OrgID,
		config.Endpoint,
		30*time.Second, // 30 seconds
		websocket.WithPingDataProvider(func() map[string]any {
			o.metaMu.Lock()
			defer o.metaMu.Unlock()
			return map[string]any{
				"fingerprint": o.fingerprint,
				"postures":    o.postures,
			}
		}),
		// Resolve the server host via the physical network's DNS, the same
		// way WireGuard endpoints are, rather than through olm's own DNS
		// override.
		websocket.WithPublicDNSProvider(func() []string {
			return o.tunnelConfig.PublicDNS
		}),
	)
	if err != nil {
		logger.Error("Failed to create olm: %v", err)
		return
	}

	o.peerSendMu.Lock()
	o.peerAddBatch.Close()
	o.peerAddBatch = monitor.NewSiteBatchSender(o.websocket, "olm/wg/server/peer/add", o.websocket.SupportsBatchedPeerAdd)
	o.peerSendMu.Unlock()

	// Create shared UDP socket and holepunch manager
	if err := o.initTunnelInfo(id); err != nil {
		logger.Error("%v", err)
		return
	}

	// Handlers for managing connection status
	o.websocket.RegisterHandler("olm/wg/connect", o.handleConnect)
	o.websocket.RegisterHandler("olm/error", o.handleOlmError)
	o.websocket.RegisterHandler("olm/terminate", o.handleTerminate)
	o.websocket.RegisterHandler("olm/restart", o.handleRestart)

	// Handlers for managing peers
	o.websocket.RegisterHandler("olm/wg/peer/add", o.handleWgPeerAdd)
	o.websocket.RegisterHandler("olm/wg/peer/remove", o.handleWgPeerRemove)
	o.websocket.RegisterHandler("olm/wg/peer/update", o.handleWgPeerUpdate)
	o.websocket.RegisterHandler("olm/wg/peer/relay", o.handleWgPeerRelay)
	o.websocket.RegisterHandler("olm/wg/peer/unrelay", o.handleWgPeerUnrelay)
	o.websocket.RegisterHandler("olm/wg/peer/punch", o.handleWgPeerPunch)
	o.websocket.RegisterHandler("olm/wg/peer/local-endpoints", o.handleWgPeerLocalEndpoints)
	o.websocket.RegisterHandler("olm/wg/peer/local", o.handleWgPeerLocal)
	o.websocket.RegisterHandler("olm/wg/peer/unlocal", o.handleWgPeerUnlocal)

	// Handlers for managing remote subnets to a peer
	o.websocket.RegisterHandler("olm/wg/peer/data/add", o.handleWgPeerAddData)
	o.websocket.RegisterHandler("olm/wg/peer/data/remove", o.handleWgPeerRemoveData)
	o.websocket.RegisterHandler("olm/wg/peer/data/update", o.handleWgPeerUpdateData)

	// Handler for peer handshake - adds exit node to holepunch rotation and notifies server
	o.websocket.RegisterHandler("olm/wg/peer/holepunch/site/add", o.handleWgPeerHolepunchAddSite)
	o.websocket.RegisterHandler("olm/wg/peer/chain/cancel", o.handleCancelChain)
	o.websocket.RegisterHandler("olm/sync", o.handleSync)

	// Handlers for the server to direct connecting/disconnecting an exit node after registration
	o.websocket.RegisterHandler("olm/wg/exitnode/connect", o.handleExitNodeConnect)
	o.websocket.RegisterHandler("olm/wg/exitnode/disconnect", o.handleExitNodeDisconnect)
	o.websocket.RegisterHandler("olm/wg/exitnode/data/update", o.handleExitNodeUpdateData)

	// Handlers for the server to push changes to the gateway site resource the
	// client selected (sites added/removed, or the resource going away)
	o.websocket.RegisterHandler("olm/wg/gateway/sites/update", o.handleGatewaySitesUpdate)
	o.websocket.RegisterHandler("olm/wg/gateway/disable", o.handleGatewayDisable)

	// Handler for the server to push a live DNS config override (upstream DNS,
	// tunnel DNS, override DNS, match domains) after registration, mirroring the
	// DNSConfig field sent on the initial "olm/wg/connect" message.
	o.websocket.RegisterHandler("olm/wg/dns/update", o.handleDNSConfigUpdate)

	// Handler for the DNS blocklist the server sends after registration and
	// again whenever the user's effective blocklist changes.
	o.websocket.RegisterHandler("olm/dns/blocklist", o.handleDNSBlocklist)

	// Handler for the AI apps the user's roles block or regulate, sent after
	// registration and whenever that changes.
	o.websocket.RegisterHandler("olm/ai/policy", o.handleAIPolicy)

	o.websocket.RegisterHandler("olm/ping/exitNodes", func(msg websocket.WSMessage) {
		logger.Debug("Received exit node ping request")

		if o.stopPingRequest != nil {
			o.stopPingRequest()
			o.stopPingRequest = nil
		}

		if !o.tunnelRunning {
			logger.Debug("Tunnel is no longer running, skipping exit node ping")
			return
		}

		var exitNodeData exitnode.ExitNodeData
		jsonData, err := json.Marshal(msg.Data)
		if err != nil {
			logger.Error("Error marshaling exit node data: %v", err)
			return
		}
		if err := json.Unmarshal(jsonData, &exitNodeData); err != nil {
			logger.Error("Error unmarshaling exit node data: %v", err)
			return
		}

		if exitNodeData.ChainId != "" {
			if exitNodeData.ChainId != o.pendingPingChainId {
				logger.Debug("Discarding duplicate/stale olm/ping/exitNodes (chainId=%s, expected=%s)", exitNodeData.ChainId, o.pendingPingChainId)
				return
			}
			o.pendingPingChainId = ""
		}

		if len(exitNodeData.ExitNodes) == 0 {
			logger.Info("No exit nodes provided")
			return
		}

		pingResults := exitnode.PingExitNodes(exitNodeData.ExitNodes, "", false)

		publicKey := o.privateKey.PublicKey()
		logger.Debug("Sending registration message to server with public key: %s, relay: %v, pingResults: %+v", publicKey, !config.Holepunch, pingResults)
		o.stopRegister, o.updateRegister = o.websocket.SendMessageInterval("olm/wg/register", map[string]any{
			"publicKey":    publicKey.String(),
			"relay":        !config.Holepunch,
			"olmVersion":   o.olmConfig.OlmVersion,
			"olmAgent":     o.olmConfig.Agent,
			"agentVersion": o.olmConfig.Version,
			"orgId":        config.OrgID,
			"userToken":    userToken,
			"fingerprint":  o.fingerprint,
			"postures":     o.postures,
			"pingResults":  pingResults,
			"disableJit":   config.DisableJIT,
			"chainId":      generateChainId(), // use a random chainId for registration updates - it won't be used for cancellation since registration is a one-time message but for tracking the session
		}, 2*time.Second, 20) // after 18 tries on the server side we send the error so dont change this without changing that
	})

	o.websocket.OnConnect(func() error {
		logger.Info("Websocket Connected")

		o.apiServer.SetConnectionStatus(true)

		if o.registered {
			o.websocket.StartPingMonitor()
			if pm := o.getPeerManager(); pm != nil {
				if peerMonitor := pm.GetPeerMonitor(); peerMonitor != nil {
					peerMonitor.ServerReconnected()
				}
			}

			logger.Debug("Already registered, skipping registration")
			return nil
		}

		// Check if tunnel is still running before starting registration
		if !o.tunnelRunning {
			logger.Debug("Tunnel is no longer running, skipping registration")
			return nil
		}

		// delay for 500ms to allow for time for the hp to get processed
		time.Sleep(500 * time.Millisecond)

		// Check again after sleep in case tunnel was stopped
		if !o.tunnelRunning {
			logger.Debug("Tunnel stopped during delay, skipping registration")
			return nil
		}

		if o.stopRegister == nil && o.stopPingRequest == nil {
			publicKey := o.privateKey.PublicKey()

			pingChainId := generateChainId()
			o.pendingPingChainId = pingChainId
			logger.Debug("Requesting exit nodes from server for ping selection")
			o.stopPingRequest, _ = o.websocket.SendMessageInterval("olm/ping/request", map[string]any{
				"chainId": pingChainId,
			}, 3*time.Second, 10)

			// Backwards-compatible one-shot registration, with no pingResults,
			// for servers that predate the exit node ping dance. Servers that
			// support it ignore backwardsCompatible register messages (see
			// handleOlmRegisterMessage server-side) and wait for the real
			// registration sent from the olm/ping/exitNodes handler above.
			bcChainId := generateChainId()
			if err := o.websocket.SendMessage("olm/wg/register", map[string]any{
				"publicKey":           publicKey.String(),
				"relay":               !config.Holepunch,
				"olmVersion":          o.olmConfig.OlmVersion,
				"olmAgent":            o.olmConfig.Agent,
				"agentVersion":        o.olmConfig.Version,
				"orgId":               config.OrgID,
				"userToken":           userToken,
				"fingerprint":         o.fingerprint,
				"postures":            o.postures,
				"backwardsCompatible": true,
				"disableJit":          config.DisableJIT,
				"chainId":             bcChainId,
			}); err != nil {
				logger.Error("Failed to send registration message: %v", err)
			}

			// Invoke onRegistered callback if configured
			if o.olmConfig.OnRegistered != nil {
				go o.olmConfig.OnRegistered()
			}
		}

		return nil
	})

	o.websocket.OnDialTargets(o.updateControlBypassEndpoints)

	o.websocket.OnTokenUpdate(func(token string, exitNodes []websocket.ExitNode) {
		// Check if tunnel is still running and hole punch manager exists
		if !o.tunnelRunning || o.holePunchManager == nil {
			logger.Debug("Tunnel stopped or hole punch manager nil, ignoring token update")
			return
		}

		o.holePunchManager.SetToken(token)

		logger.Debug("Got exit nodes for hole punching: %v", exitNodes)

		// Convert websocket.ExitNode to holepunch.ExitNode
		hpExitNodes := make([]holepunch.ExitNode, len(exitNodes))
		for i, node := range exitNodes {
			relayPort := node.RelayPort
			if relayPort == 0 {
				relayPort = 21820 // default relay port
			}

			hpExitNodes[i] = holepunch.ExitNode{
				Endpoint:  node.Endpoint,
				RelayPort: relayPort,
				PublicKey: node.PublicKey,
				SiteIds:   node.SiteIds,
			}
		}

		logger.Debug("Updated hole punch exit nodes: %v", hpExitNodes)

		// pm can be nil here: this callback runs from establishConnection, as
		// part of the initial token/auth fetch, which happens well before the
		// server's "olm/wg/connect" message creates the peer manager in
		// handleConnect - so on a fresh connect there usually isn't one yet.
		// o.hpBypassEndpoints is still updated unconditionally so it reflects
		// the current set regardless; flushPendingHolepunchBypassEndpoints
		// (called from handleConnect once the peer manager exists) pushes
		// whatever was recorded here into it.
		pm := o.getPeerManager()
		newBypassEndpoints := make(map[string]bool, len(hpExitNodes))
		for _, node := range hpExitNodes {
			newBypassEndpoints[net.JoinHostPort(node.Endpoint, strconv.Itoa(int(node.RelayPort)))] = true
		}

		o.hpBypassMu.Lock()
		if pm != nil {
			for hostport := range newBypassEndpoints {
				if !o.hpBypassEndpoints[hostport] {
					pm.AddGatewayBypassEndpoint(hostport)
				}
			}
			for hostport := range o.hpBypassEndpoints {
				if !newBypassEndpoints[hostport] {
					pm.RemoveGatewayBypassEndpoint(hostport)
				}
			}
		}
		o.hpBypassEndpoints = newBypassEndpoints
		o.hpBypassMu.Unlock()

		// Start hole punching using the manager
		logger.Info("Starting hole punch for %d exit nodes", len(exitNodes))
		if err := o.holePunchManager.StartMultipleExitNodes(hpExitNodes); err != nil {
			logger.Warn("Failed to start hole punch: %v", err)
		}
	})

	o.websocket.OnAuthError(func(statusCode int, message string) {
		// Check if tunnel is still running
		if !o.tunnelRunning {
			logger.Debug("Tunnel stopped, ignoring auth error")
			return
		}

		logger.Error("Authentication error (status %d): %s. Terminating tunnel.", statusCode, message)
		o.apiServer.SetTerminated(true)
		o.apiServer.SetConnectionStatus(false)
		o.apiServer.SetRegistered(false)
		o.apiServer.ClearOlmError()
		o.apiServer.ClearPeerStatuses()
		o.apiServer.SetGatewayStatus(false, 0, nil)
		network.ClearNetworkSettings()

		o.Close()

		if o.olmConfig.OnAuthError != nil {
			go o.olmConfig.OnAuthError(statusCode, message)
		}

		if o.olmConfig.OnTerminated != nil {
			go o.olmConfig.OnTerminated()
		}
	})

	// Indicate that tunnel is starting
	o.tunnelWg.Add(1)
	defer o.tunnelWg.Done()

	// Connect to the WebSocket server
	if err := o.websocket.Connect(); err != nil {
		logger.Error("Failed to connect to server: %v", err)
		return
	}
	defer func() { _ = o.websocket.Close() }()

	// Wait for context cancellation
	<-tunnelCtx.Done()
	logger.Info("Tunnel process context cancelled, cleaning up")
}

func (o *Olm) Close() {
	// Stop registration first to prevent it from trying to use closed websocket
	if o.stopRegister != nil {
		logger.Debug("Stopping registration interval")
		o.stopRegister()
		o.stopRegister = nil
	}

	if o.stopPingRequest != nil {
		logger.Debug("Stopping exit node ping request interval")
		o.stopPingRequest()
		o.stopPingRequest = nil
	}

	// Stop all pending peer init and send senders before closing websocket
	o.peerSendMu.Lock()
	for _, stop := range o.stopPeerInits {
		if stop != nil {
			stop()
		}
	}
	o.stopPeerInits = make(map[string]func())
	for _, sender := range o.stopPeerSends {
		if sender.stop != nil {
			sender.stop()
		}
	}
	o.stopPeerSends = make(map[string]peerSender)
	o.jitPendingSites = make(map[int]string)
	o.peerAddBatch.Close()
	o.peerAddBatch = nil
	o.peerSendMu.Unlock()

	// send a disconnect message to the cloud to show disconnected
	if o.websocket != nil {
		o.websocket.SendMessage("olm/disconnecting", map[string]any{})
		// Close the websocket connection after sending disconnect
		_ = o.websocket.Close()
		o.websocket = nil
	}

	// Restore original DNS configuration (skipped when the host platform
	// manages DNS natively - see NativeDNSManaged - since olm never installed
	// its own override in that case)
	// we do this first to avoid any DNS issues if something else gets stuck
	if !o.tunnelConfig.NativeDNSManaged {
		if err := dnsOverride.RestoreDNSOverride(); err != nil {
			logger.Error("Failed to restore DNS: %v", err)
		}

		// Stop the watchdog *after* a successful DNS restore so that if we
		// somehow crash mid-restore the watchdog still has a chance to clean
		// up. The watchdog itself is a no-op if it was never spawned.
		o.stopDNSWatchdog()
	}

	if o.tunnelConfig.SubnetRouter {
		if err := subnetrouter.Disable(o.tunnelConfig.InterfaceName); err != nil {
			logger.Error("Failed to disable subnet router: %v", err)
		}
	}

	if o.holePunchManager != nil {
		o.holePunchManager.Stop()
		o.holePunchManager = nil
	}

	// Stop the system DNS monitor after hole punch is stopped (it feeds
	// publicDNS into the hole punch manager).
	if o.dnsMonitor != nil {
		o.dnsMonitor.Stop()
		o.dnsMonitor = nil
	}

	// Close() also calls Stop() internally
	o.peerManagerMu.Lock()
	if o.peerManager != nil {
		o.peerManager.Close()
		o.peerManager = nil
	}
	o.peerManagerMu.Unlock()

	// The WireGuard device and TUN interface are being torn down below, which takes
	// the exit node peer and its secondary address with them - just clear the
	// in-memory record so a stale config isn't reused on the next connect. The
	// peer manager (and its gateway bypass-route state, including anything
	// registered for this exit node or for hole-punch nodes below) was already
	// torn down above, so these resets are purely to avoid stale diffing state
	// carrying into the next connect, not for route cleanup.
	o.exitNodeMu.Lock()
	o.exitNode = nil
	o.exitNodeResolvedEndpoint = ""
	o.exitNodeMu.Unlock()

	o.hpBypassMu.Lock()
	o.hpBypassEndpoints = make(map[string]bool)
	o.hpBypassMu.Unlock()

	o.controlBypassMu.Lock()
	o.controlBypassEndpoints = make(map[string]bool)
	o.controlBypassMu.Unlock()

	if o.uapiListener != nil {
		_ = o.uapiListener.Close()
		o.uapiListener = nil
	}

	if o.logFile != nil {
		_ = o.logFile.Close()
		o.logFile = nil
	}

	// Stop DNS proxy first - it uses the middleDev for packet filtering
	if o.dnsProxy != nil {
		logger.Debug("Stopping DNS proxy")
		o.dnsProxy.Stop()
		o.dnsProxy = nil
	}
	// After the proxy, so a block page update still in flight sees it stopped.
	o.stopBlockPage()
	o.apiServer.SetDNSBlockedProvider(nil)
	o.apiServer.SetUDPBlockedProvider(nil)
	o.clearDNSBlocklist()
	o.clearAIGovernance()

	// Close MiddleDevice first - this closes the TUN and signals the closed channel
	// This unblocks the pump goroutine and allows WireGuard's TUN reader to exit
	// Note: o.tdev is closed by o.middleDev.Close() since middleDev wraps it
	if o.middleDev != nil {
		logger.Debug("Closing MiddleDevice")
		_ = o.middleDev.Close()
		o.middleDev = nil
	} else if o.tdev != nil {
		// If middleDev was never created but tdev exists, close it directly
		logger.Debug("Closing TUN device directly (no MiddleDevice)")
		_ = o.tdev.Close()
		o.tdev = nil
	} else if o.tunnelConfig.FileDescriptorTun != 0 {
		// If we never created a device from the FD, close it explicitly
		// This can happen if tunnel is stopped during registration before handleConnect
		logger.Debug("Closing unused TUN file descriptor %d", o.tunnelConfig.FileDescriptorTun)
		if err := closeFD(o.tunnelConfig.FileDescriptorTun); err != nil {
			logger.Error("Failed to close TUN file descriptor: %v", err)
		} else {
			logger.Info("Closed unused TUN file descriptor")
		}
		o.tunnelConfig.FileDescriptorTun = 0
	}

	// Now close WireGuard device - its TUN reader should have exited by now
	// This will call sharedBind.Close() which releases WireGuard's reference
	if o.dev != nil {
		logger.Debug("Closing WireGuard device")
		o.dev.Close()
		o.dev = nil
	}

	o.stopPhysicalBindWatcher()
	o.stopEndpointFamilyWatcher()

	// Release the hole punch reference to the shared bind (WireGuard already
	// released its reference via dev.Close())
	if o.sharedBind != nil {
		logger.Debug("Releasing shared bind (refcount before release: %d)", o.sharedBind.GetRefCount())
		_ = o.sharedBind.Release()
		logger.Info("Released shared UDP bind")
		o.sharedBind = nil
	}

	logger.Info("Olm service stopped")
}

// StopTunnel stops just the tunnel process and websocket connection
// without shutting down the entire application
func (o *Olm) StopTunnel() error {
	logger.Info("Stopping tunnel process")

	if !o.tunnelRunning {
		logger.Debug("Tunnel not running, nothing to stop")
		return nil
	}

	// Reset the running state BEFORE cleanup to prevent callbacks from accessing nil pointers
	o.registered = false
	o.tunnelRunning = false

	// Cancel the tunnel context if it exists
	if o.tunnelCancel != nil {
		logger.Debug("Cancelling tunnel context")
		o.tunnelCancel()
	}

	// Wait for the tunnel goroutine to complete
	logger.Debug("Waiting for tunnel goroutine to finish")
	o.tunnelWg.Wait()
	logger.Debug("Tunnel goroutine finished")

	// Close() will handle sending disconnect message and closing websocket
	o.Close()

	// Update API server status
	o.apiServer.SetConnectionStatus(false)
	o.apiServer.SetRegistered(false)
	o.apiServer.ClearOlmError()
	o.apiServer.SetGatewayStatus(false, 0, nil)

	network.ClearNetworkSettings()
	o.apiServer.ClearPeerStatuses()

	logger.Info("Tunnel process stopped")

	return nil
}

func (o *Olm) StopApi() error {
	if o.apiServer != nil {
		err := o.apiServer.Stop()
		if err != nil {
			return fmt.Errorf("failed to stop API server: %w", err)
		}
	}

	return nil
}

func (o *Olm) StartApi() error {
	if o.apiServer != nil {
		err := o.apiServer.Start()
		if err != nil {
			return fmt.Errorf("failed to start API server: %w", err)
		}
	}

	return nil
}

func (o *Olm) GetStatus() api.StatusResponse {
	return o.apiServer.GetStatus()
}

func (o *Olm) SwitchOrg(orgID string) error {
	logger.Info("Processing org switch request to orgId: %s", orgID)

	// When the host app owns the TUN device (Apple, Android), StopTunnel
	// closes the descriptor olm was given, so starting again from startConfig
	// would reuse a stale number and the tunnel would never come up in the
	// new org. Restart through the host instead, the same way as olm/restart:
	// it supplies a fresh descriptor and starts from RestartTunnelConfig,
	// which reads the org ID set here.
	if o.startConfig.FileDescriptorTun != 0 {
		if o.olmConfig.OnRestart == nil {
			return fmt.Errorf("switching organizations while connected is not supported by this app: disconnect and connect again")
		}
		o.startConfig.OrgID = orgID
		o.tunnelConfig.OrgID = orgID
		o.apiServer.SetOrgID(orgID)
		if !o.tunnelRunning {
			return nil
		}
		// Cleared once the tunnel registers again (or is terminated).
		o.apiServer.SetRestarting(true)
		go o.olmConfig.OnRestart()
		return nil
	}

	// Report the switch as a restart so UIs polling /status show the tunnel
	// registering again instead of counting it as a lost connection.
	if o.tunnelRunning {
		o.apiServer.SetRestarting(true)
	}

	// stop the tunnel
	if err := o.StopTunnel(); err != nil {
		return fmt.Errorf("failed to stop existing tunnel: %w", err)
	}

	// Update the org ID in the API server and global config
	o.apiServer.SetOrgID(orgID)

	o.tunnelConfig.OrgID = orgID

	// Restart the tunnel with the same config but new org ID. Start from the
	// config as originally given: o.tunnelConfig holds detected DNS servers,
	// which StartTunnel would otherwise treat as statically configured.
	cfg := o.startConfig
	cfg.OrgID = orgID
	go o.StartTunnel(cfg)

	return nil
}

// RestartTunnelConfig returns the config to restart the tunnel with: the one
// it was last started with, updated with the current gateway selection and
// device metadata, and using fileDescriptorTun as the TUN device (0 to let
// olm create its own). Call it before StopTunnel, which clears the gateway
// status this reads.
func (o *Olm) RestartTunnelConfig(fileDescriptorTun uint32) TunnelConfig {
	cfg := o.startConfig
	cfg.FileDescriptorTun = fileDescriptorTun

	status := o.apiServer.GetStatus()
	if status.GatewayActive {
		cfg.GatewaySiteResourceId = status.GatewaySiteResourceId
		cfg.GatewaySiteIds = append([]int(nil), status.GatewaySiteIds...)
	} else {
		cfg.GatewaySiteResourceId = 0
		cfg.GatewaySiteIds = nil
	}

	o.metaMu.Lock()
	cfg.InitialFingerprint = o.fingerprint
	cfg.InitialPostures = o.postures
	o.metaMu.Unlock()

	return cfg
}

func (o *Olm) SetFingerprint(data map[string]any) {
	o.metaMu.Lock()
	defer o.metaMu.Unlock()

	o.fingerprint = data
}

func (o *Olm) SetPostures(data map[string]any) {
	o.metaMu.Lock()
	defer o.metaMu.Unlock()

	o.postures = data
}

// SetSystemDNS reports DNS servers observed by platform-native code. On
// Android and iOS olm cannot read the OS's DNS configuration itself (unlike
// Linux/macOS/Windows, see dns.readSystemDNS), so the app/extension detects
// the real pre-override DNS servers and pushes them here as the network
// changes. The list is applied through the same exclude-IP filtering and
// change detection as the internally-polled SystemDNSMonitor.
func (o *Olm) SetSystemDNS(servers []string) {
	logger.Info("SetSystemDNS called with: %v", servers)
	if o.dnsMonitor == nil {
		// StartTunnel hasn't created the monitor yet (mobile platforms may push a
		// value the moment they start observing, before the tunnel goroutine has
		// gotten far enough to construct it). Stash it so StartTunnel can apply it
		// instead of falling back to a hardcoded default DNS server.
		o.pendingSystemDNSMu.Lock()
		o.pendingSystemDNS = servers
		o.pendingSystemDNSMu.Unlock()
		logger.Debug("dnsMonitor not yet started, queued SetSystemDNS value")
		return
	}
	o.dnsMonitor.ReportExternal(servers)
}

// takePendingSystemDNS returns and clears any SetSystemDNS value reported before
// dnsMonitor existed.
func (o *Olm) takePendingSystemDNS() []string {
	o.pendingSystemDNSMu.Lock()
	defer o.pendingSystemDNSMu.Unlock()
	pending := o.pendingSystemDNS
	o.pendingSystemDNS = nil
	return pending
}

// SetPowerMode switches between normal and low power modes
// In low power mode: websocket is closed (stopping pings) and monitoring intervals are set to 10 minutes
// In normal power mode: websocket is reconnected (restarting pings) and monitoring intervals are restored
// Wake-up has a 3-second debounce to prevent rapid flip-flopping; sleep is immediate
func (o *Olm) SetPowerMode(mode string) error {
	// Validate mode
	if mode != "normal" && mode != "low" {
		return fmt.Errorf("invalid power mode: %s (must be 'normal' or 'low')", mode)
	}

	o.powerModeMu.Lock()
	defer o.powerModeMu.Unlock()

	// If already in the requested mode, return early
	if o.currentPowerMode == mode {
		// Cancel any pending wake-up timer if we're already in normal mode
		if mode == "normal" && o.wakeUpTimer != nil {
			o.wakeUpTimer.Stop()
			o.wakeUpTimer = nil
		}
		logger.Debug("Already in %s power mode", mode)
		return nil
	}

	if mode == "low" {
		// Low Power Mode: Cancel any pending wake-up and immediately go to sleep

		// Cancel pending wake-up timer if any
		if o.wakeUpTimer != nil {
			logger.Debug("Cancelling pending wake-up timer")
			o.wakeUpTimer.Stop()
			o.wakeUpTimer = nil
		}

		logger.Info("Switching to low power mode")

		// Update API server connection status
		if o.apiServer != nil {
			o.apiServer.SetConnectionStatus(false)
		}

		if o.websocket != nil {
			logger.Info("Disconnecting websocket for low power mode")
			if err := o.websocket.Disconnect(); err != nil {
				logger.Error("Error disconnecting websocket: %v", err)
			}
		}

		lowPowerInterval := 10 * time.Minute

		if pm := o.getPeerManager(); pm != nil {
			peerMonitor := pm.GetPeerMonitor()
			if peerMonitor != nil {
				peerMonitor.SetPeerInterval(lowPowerInterval, lowPowerInterval)
				peerMonitor.SetPeerHolepunchInterval(lowPowerInterval, lowPowerInterval)
				logger.Info("Set monitoring intervals to 10 minutes for low power mode")
			}
			pm.UpdateAllPeersPersistentKeepalive(0) // disable
		}

		if o.holePunchManager != nil {
			o.holePunchManager.SetServerHolepunchInterval(lowPowerInterval, lowPowerInterval)
		}

		o.currentPowerMode = "low"
		logger.Info("Switched to low power mode")

	} else {
		// Normal Power Mode: Start debounce timer before actually waking up

		// If there's already a pending wake-up timer, don't start another
		if o.wakeUpTimer != nil {
			logger.Debug("Wake-up already pending, ignoring duplicate request")
			return nil
		}

		logger.Info("Wake-up requested, starting %v debounce timer", o.wakeUpDebounce)

		o.wakeUpTimer = time.AfterFunc(o.wakeUpDebounce, func() {
			o.powerModeMu.Lock()
			defer o.powerModeMu.Unlock()

			// Clear the timer reference
			o.wakeUpTimer = nil

			// Double-check we're still in low power mode (could have changed)
			if o.currentPowerMode == "normal" {
				logger.Debug("Already in normal mode after debounce, skipping wake-up")
				return
			}

			logger.Info("Debounce complete, switching to normal power mode")

			logger.Info("Reconnecting websocket for normal power mode")
			if o.websocket != nil {
				if err := o.websocket.Connect(); err != nil {
					logger.Error("Failed to reconnect websocket: %v", err)
					return
				}
			}

			// Restore intervals and reconnect websocket
			if pm := o.getPeerManager(); pm != nil {
				peerMonitor := pm.GetPeerMonitor()
				if peerMonitor != nil {
					peerMonitor.ResetPeerHolepunchInterval()
					peerMonitor.ResetPeerInterval()
				}

				pm.UpdateAllPeersPersistentKeepalive(5)
			}

			if o.holePunchManager != nil {
				o.holePunchManager.ResetServerHolepunchInterval()
			}

			o.currentPowerMode = "normal"
			logger.Info("Switched to normal power mode")
		})
	}

	return nil
}

// PokeConnection sends an immediate ping over the control websocket rather
// than waiting for the next scheduled ping interval or read-deadline expiry,
// so a live connection confirms itself in one round trip and a dead one -
// undetectable while the underlying host was asleep, since nothing runs
// during real system sleep to notice - starts reconnecting right away. This
// is meant to be driven by an actual "device woke up" hook, not a timer, so
// recovery stays tied to a real signal rather than a guess about how long
// reconnecting might take. No-op if the tunnel isn't running.
func (o *Olm) PokeConnection() {
	if o.websocket != nil {
		o.websocket.PingNow()
	}
}

// RebindSocket recreates the UDP socket when network connectivity changes.
// This is necessary on macOS, iOS and Android when transitioning between WiFi and
// cellular, as the old socket becomes stale and can no longer route packets. It also
// replaces the connection to the server and checks again whether sites are reachable.
// Call this method when detecting a network path change.
func (o *Olm) RebindSocket() error {
	if o.sharedBind == nil {
		return fmt.Errorf("shared bind is not initialized")
	}

	// Close the old socket first to release the port, then try to rebind to the same port
	currentPort, err := o.sharedBind.CloseSocket()
	if err != nil {
		return fmt.Errorf("failed to close old socket: %w", err)
	}

	logger.Info("Rebinding UDP socket (released port: %d)", currentPort)

	// Create a new UDP socket
	var newConn *net.UDPConn
	var newPort uint16

	// First try to bind to the same port (now available since we closed the old socket)
	localAddr := &net.UDPAddr{
		Port: int(currentPort),
		IP:   net.IPv4zero,
	}

	// Picked again on every rebind: the new network may not have the same
	// address families as the old one.
	bindNetwork := sharedBindNetwork()
	newConn, err = net.ListenUDP(bindNetwork, localAddr)
	if err != nil {
		// If we can't reuse the port, find a new one
		logger.Warn("Could not rebind to port %d, finding new port: %v", currentPort, err)
		newPort, err = util.FindAvailableUDPPort(49152, 65535)
		if err != nil {
			return fmt.Errorf("failed to find available UDP port: %w", err)
		}

		localAddr = &net.UDPAddr{
			Port: int(newPort),
			IP:   net.IPv4zero,
		}

		newConn, err = net.ListenUDP(bindNetwork, localAddr)
		if err != nil {
			return fmt.Errorf("failed to create new UDP socket: %w", err)
		}
	} else {
		newPort = currentPort
	}

	o.pinToPhysicalInterface(o.tunnelConfig.InterfaceName, newConn)

	// Rebind the shared bind with the new connection
	if err := o.sharedBind.Rebind(newConn); err != nil {
		newConn.Close()
		return fmt.Errorf("failed to rebind shared bind: %w", err)
	}
	o.addIPv6Socket(o.sharedBind)

	logger.Info("Successfully rebound UDP socket on port %d", newPort)

	// A rebind is requested on network changes; the bypass routes may need
	// to follow the new physical path too.
	if pm := o.getPeerManager(); pm != nil {
		pm.ReconcileGatewayBypassRoutes()
		if peerMonitor := pm.GetPeerMonitor(); peerMonitor != nil {
			peerMonitor.NetworkChanged()
		}
	}

	// The new network may not have the address family the exit node and
	// relay endpoints were picked for. Drop the hole punch address cache now
	// so the punch triggered below resolves again; moving the WireGuard
	// endpoints needs DNS lookups, so it runs in the background.
	if o.holePunchManager != nil {
		o.holePunchManager.RefreshAddresses()
	}
	go o.refreshEndpointFamilies()

	// The connection to the server is tied to the old network's address too
	if o.websocket != nil {
		o.websocket.Reconnect()
	}

	// Check if we're in low power mode before triggering hole punch
	o.powerModeMu.Lock()
	isLowPower := o.currentPowerMode == "low"
	o.powerModeMu.Unlock()

	// Only trigger hole punch if not in low power mode
	if !isLowPower && o.holePunchManager != nil {
		o.holePunchManager.TriggerHolePunch()
		o.holePunchManager.ResetServerHolepunchInterval()
		logger.Info("Triggered hole punch after socket rebind")
	} else if isLowPower {
		logger.Info("Skipping hole punch trigger due to low power mode")
	}

	return nil
}

func (o *Olm) AddDevice(fd uint32) error {
	if o.middleDev == nil {
		return fmt.Errorf("middle device is not initialized")
	}

	if o.tunnelConfig.MTU == 0 {
		return fmt.Errorf("tunnel MTU is not set")
	}

	tdev, err := olmDevice.CreateTUNFromFD(fd, o.tunnelConfig.MTU)
	if err != nil {
		return fmt.Errorf("failed to create TUN device from fd: %v", err)
	}

	// Update interface name if available
	if realInterfaceName, err2 := tdev.Name(); err2 == nil {
		o.tunnelConfig.InterfaceName = realInterfaceName
	}

	// Replace the existing TUN device in the middle device with the new one
	o.middleDev.AddDevice(tdev)

	logger.Info("Added device from file descriptor %d", fd)

	return nil
}

func GetNetworkSettingsJSON() (string, error) {
	return network.GetJSON()
}

func GetNetworkSettingsIncrementor() int {
	return network.GetIncrementor()
}
