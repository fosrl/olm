package olm

import (
	"fmt"
	"time"

	"github.com/fosrl/olm/dns"
	"github.com/fosrl/olm/peers"
)

type WgData struct {
	Sites    []peers.SiteConfig `json:"sites"`
	TunnelIP string             `json:"tunnelIP"`
	// TunnelIPv6 is our IPv6 address (with prefix) on the site tunnel, sent
	// by servers that support IPv6 over the tunnel. Optional: without it
	// the tunnel is IPv4-only.
	TunnelIPv6    string           `json:"tunnelIPv6,omitempty"`
	UtilitySubnet string           `json:"utilitySubnet"` // this is for things like the DNS server, and alias addresses
	ExitNode      *ExitNodeConfig  `json:"exitNode,omitempty"`
	DNSConfig     *DNSConfigUpdate `json:"dnsConfig,omitempty"`
}

// DNSConfigUpdate describes a server-driven override of the olm client's DNS
// configuration - the same settings that can otherwise only be set locally
// (see TunnelConfig's UpstreamDNS/OverrideDNS/TunnelDNS/MatchDomains). It
// arrives on the initial "olm/wg/connect" message and can also be sent later
// via "olm/wg/dns/update" to change the running config without reconnecting.
// Every field is optional/nil-able: an omitted field leaves the client's
// current value (local config, or whatever a previous update set) unchanged,
// while a present field always overrides it. Each MatchDomains entry is a
// pattern string, as older servers send, or an object that also says where
// its queries go (see dns.MatchDomain).
type DNSConfigUpdate struct {
	UpstreamDNS  []string          `json:"upstreamDns,omitempty"`
	OverrideDNS  *bool             `json:"overrideDns,omitempty"`
	TunnelDNS    *bool             `json:"tunnelDns,omitempty"`
	MatchDomains []dns.MatchDomain `json:"matchDomains,omitempty"`
}

// ExitNodeConfig describes an exit node the olm client can connect to for
// resources (e.g. inference) hosted on that node, separate from the site
// peers. It lives in a different address space than the site tunnel - the
// client is assigned TunnelIP (within the exit node's subnet) to reach the
// node at ServerIP. It arrives on the initial "olm/wg/connect" message and can
// also be sent later via "olm/wg/exitnode/connect" / "olm/wg/exitnode/disconnect"
// so the server can direct a client to connect/disconnect after registration.
type ExitNodeConfig struct {
	Connect   bool     `json:"connect"`
	Endpoint  string   `json:"endpoint"`
	RelayPort uint16   `json:"relayPort"`
	PublicKey string   `json:"publicKey"`
	ServerIP  string   `json:"serverIP"`
	TunnelIP  string   `json:"tunnelIP"`
	Aliases   []string `json:"aliases,omitempty"`
}

// ExitNodeUpdateData describes a change to data associated with the currently
// connected exit node, e.g. when a resource's alias is renamed on the server.
// Aliases have no per-alias address here since every exit node alias resolves
// to the exit node's own ServerIP. More fields can be added here in the
// future as other exit node data becomes updatable.
type ExitNodeUpdateData struct {
	OldAliases []string `json:"oldAliases,omitempty"`
	NewAliases []string `json:"newAliases,omitempty"`
}

type SyncData struct {
	Sites     []peers.SiteConfig `json:"sites"`
	ExitNodes []SyncExitNode     `json:"exitNodes"`
	// ExitNode is the exit node the client itself is assigned to (for site
	// resources hosted on it, e.g. inference), mirroring the ExitNode field
	// on WgData sent at registration. It is separate from ExitNodes above,
	// which is only the set of exit nodes used for hole punching.
	ExitNode *ExitNodeConfig `json:"exitNode,omitempty"`
}

type SyncExitNode struct {
	Endpoint  string `json:"endpoint"`
	RelayPort uint16 `json:"relayPort"`
	PublicKey string `json:"publicKey"`
	SiteIds   []int  `json:"siteIds"`
}

type OlmConfig struct {
	// Logging
	LogLevel    string
	LogFilePath string

	// HTTP server
	EnableAPI  bool
	HTTPAddr   string
	SocketPath string
	Version    string // version of the agent (the app embedding olm)
	Agent      string
	// OlmVersion is the version of the github.com/fosrl/olm module itself.
	// Optional: when empty it is read from the binary's build info.
	OlmVersion string

	WakeUpDebounce time.Duration

	// Debugging
	PprofAddr string // Address to serve pprof on (e.g., "localhost:6060")

	// Callbacks
	OnRegistered func()
	OnConnected  func()
	OnTerminated func()
	OnAuthError  func(statusCode int, message string) // Called when auth fails (401/403)
	OnOlmError   func(code string, message string)    // Called when registration fails
	OnExit       func()                               // Called when exit is requested via API
	// OnRestart is called when the server asks the client to restart its
	// connection (olm/restart), and by SwitchOrg. Hosts that hand olm a TUN
	// file descriptor must set it and restart the tunnel themselves, starting
	// from RestartTunnelConfig, since olm cannot get a new descriptor. When
	// unset, olm restarts in-process if it owns its TUN device and ignores the
	// request (or refuses the org switch) otherwise.
	OnRestart func()

	// DNS watchdog (optional). When WatchdogSubcommand is non-empty, the
	// olm package will spawn an external watchdog subprocess after a DNS
	// override is installed. The watchdog will reset the system DNS if
	// this process dies before it can call RestoreDNSOverride.
	//
	// The watchdog is launched as:
	//   <WatchdogExecutable> <WatchdogSubcommand...> \
	//       --parent-pid=<pid> --interface=<name> [--socket=<path>]
	//
	// When WatchdogExecutable is empty, os.Executable() of the calling
	// process is used. WatchdogLogFile defaults to /dev/null.
	WatchdogExecutable string
	WatchdogSubcommand []string
	WatchdogLogFile    string

	// BlockPageDir is where olm keeps the certificate authority it creates
	// to show the block page for blocked HTTPS sites. Empty uses
	// blockpage.DefaultDir(), which is empty (no HTTPS block pages) on
	// platforms where olm cannot add a trusted root itself, and when not
	// running as root.
	BlockPageDir string
	// DisableBlockPage turns the block page off: blocked domains always fail
	// to resolve, and no CA is created or added to the trust store.
	DisableBlockPage bool
	// BlockPageTrustByHost leaves adding the CA to the trust store to the
	// host app, for where olm cannot get the user's approval itself (the
	// macOS system extension). olm only checks whether the CA is trusted;
	// the status API reports needsTrust, and the app fetches the CA from
	// GET /blockpage/ca, installs it, then calls POST /blockpage/recheck.
	BlockPageTrustByHost bool
}

type TunnelConfig struct {
	// Connection settings
	Endpoint  string
	ID        string
	Secret    string
	UserToken string

	// Network settings
	MTU           int
	DNS           string
	UpstreamDNS   []string
	PublicDNS     []string
	InterfaceName string

	// MatchDomains lists FQDN wildcard patterns (using * and ? wildcards) that
	// olm should check against local records and resolve. Each entry can name
	// its own DNS servers and whether to query them through the tunnel (see
	// dns.MatchDomain); an entry that doesn't uses UpstreamDNS and TunnelDNS.
	// Queries that don't match any pattern are sent directly to the host's own
	// system DNS servers (PublicDNS) instead of being handled by the DNS proxy
	// at all. An empty MatchDomains matches every query, preserving prior
	// behavior. Use dns.MatchDomainsFromStrings to convert a list of patterns.
	MatchDomains []dns.MatchDomain

	// Advanced
	Holepunch     bool
	TlsClientCert string

	// Parsed values (not in JSON)
	PingIntervalDuration time.Duration
	PingTimeoutDuration  time.Duration

	OrgID string
	// DoNotCreateNewClient bool

	FileDescriptorTun  uint32
	FileDescriptorUAPI uint32

	EnableUAPI bool

	OverrideDNS bool
	TunnelDNS   bool

	// NativeDNSManaged indicates the DNS override is already applied natively by
	// the host platform (e.g. NEDNSSettings on macOS/iOS), scoped to the tunnel
	// session and auto-cleaned by the OS regardless of how the session ends. When
	// true, olm skips installing its own raw scutil-based override (and the
	// subprocess watchdog that guards it) since there is nothing for it to add
	// and nothing that can leak.
	NativeDNSManaged bool

	InitialFingerprint map[string]any
	InitialPostures    map[string]any

	DisableRelay bool

	// DisableTCPRelay stops olm from reaching exit nodes over TCP port 443
	// when the network blocks UDP.
	DisableTCPRelay bool

	// DisableJIT asks the server to send every site in the initial connect
	// message instead of switching to just-in-time mode, where sites are
	// connected one at a time as their resources are resolved. The server
	// uses JIT mode once a client has more sites than the org's JIT limit;
	// a client doing batch work across thousands of sites needs them all
	// up front. Defaults to false.
	DisableJIT bool

	// PreferLocalRoutes, when enabled, adds tunnel routes with an explicit
	// high metric/priority so that an overlapping local/connected route to
	// the same destination always takes precedence over the VPN route,
	// rather than the two racing based on insertion order. Defaults to
	// false, preserving the routing behavior from before this option was
	// introduced.
	PreferLocalRoutes bool

	// SubnetRouter, when enabled, lets this client forward traffic from its
	// local network out over the tunnel: forwarded packets are NATed to the
	// client's own tunnel IP before being encrypted, since the server side
	// authorizes traffic by the client's tunnel identity, not by whatever
	// LAN address it originally arrived with. Linux only. Defaults to false.
	SubnetRouter bool

	// DisableRoutesAndAliasesOnExitNode, when enabled, makes the exit node
	// take precedence over individual resources: for as long as an exit node
	// is connected, olm removes routes to the host's routing table for site
	// resources (server IPs, remote subnets) and their alias DNS records, and
	// restores them the moment the exit node disconnects. If the tunnel
	// starts with an exit node already selected, these routes/aliases are
	// never added in the first place. The exit node's own routes and aliases
	// are unaffected, and it can connect/disconnect at any time - via the
	// initial connect, a server push (olm/wg/exitnode/connect|disconnect), or
	// the local API - all of which converge through the same connect/
	// disconnect path (see PeerManager.SetExitNode/ClearExitNode).
	// WireGuard AllowedIPs are still configured throughout, so the tunnel can
	// still be used by anything that reaches it without the OS routing table
	// (e.g. a file descriptor/netstack consumer). Gateway routes (the
	// default-route-equivalent and its endpoint bypass routes) are unaffected
	// and are always installed. Defaults to false.
	DisableRoutesAndAliasesOnExitNode bool

	// GatewaySiteIds, when non-empty, designates these site IDs as gateway
	// (full-tunnel/default-route) candidates from the moment the tunnel
	// starts, for callers that want a gateway already established rather
	// than issuing a separate SelectGateway API call after connecting.
	GatewaySiteIds []int

	// GatewaySiteResourceId is the numeric ID (not the niceId, which can be
	// renamed) of the gateway-mode site resource GatewaySiteIds were selected
	// from. Required when GatewaySiteIds is non-empty; it is what lets olm
	// apply server-pushed gateway updates only for the resource the user
	// actually connected through.
	GatewaySiteResourceId int
}

// String hides the credentials, so the config can be logged. The apps log it
// with %+v too, which uses this method.
func (c TunnelConfig) String() string {
	if c.Secret != "" {
		c.Secret = "[redacted]"
	}
	if c.UserToken != "" {
		c.UserToken = "[redacted]"
	}
	// plain has no String method, so this doesn't call itself
	type plain TunnelConfig
	return fmt.Sprintf("%+v", plain(c))
}
