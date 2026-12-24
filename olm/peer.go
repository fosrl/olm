package olm

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/fosrl/newt/holepunch"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/util"
	"github.com/fosrl/olm/peers"
	"github.com/fosrl/olm/websocket"
)

func (o *Olm) handleWgPeerAdd(msg websocket.WSMessage) {
	logger.Debug("Received add-peer message: %v", msg.Data)

	// Check if tunnel is still running
	if !o.tunnelRunning {
		logger.Debug("Tunnel stopped, ignoring add-peer message")
		return
	}

	// Check if connection setup is complete
	if !o.registered {
		logger.Warn("Not connected, ignoring add-peer message")
		return
	}

	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring add-peer message: peerManager is nil (shutdown in progress)")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling data: %v", err)
		return
	}

	// A server answering a batched olm/wg/server/peer/add sends every site in
	// one message as a peers list; otherwise the message is a single site.
	var addMsg struct {
		Peers []peerAddData `json:"peers"`
	}
	if err := json.Unmarshal(jsonData, &addMsg); err != nil {
		logger.Error("Error unmarshaling add data: %v", err)
		return
	}
	if addMsg.Peers == nil {
		var single peerAddData
		if err := json.Unmarshal(jsonData, &single); err != nil {
			logger.Error("Error unmarshaling add data: %v", err)
			return
		}
		addMsg.Peers = []peerAddData{single}
	}

	o.peerSendMu.Lock()
	for _, p := range addMsg.Peers {
		o.cancelPeerSendLocked(p.ChainId, p.SiteId)
	}
	o.peerSendMu.Unlock()

	added := 0
	for _, p := range addMsg.Peers {
		if p.PublicKey == "" {
			logger.Warn("Skipping add-peer for site %d (%s): no public key available (site may not be connected)", p.SiteId, p.Name)
			continue
		}

		// Trigger a hole punch so that if the peer decides to relay we have
		// already punched close to when we need it. Coalesced, so a batch
		// of thousands of peers still sends one.
		o.triggerHolePunch()

		if err := pm.AddPeer(p.SiteConfig); err != nil {
			logger.Error("Failed to add peer for site %d: %v", p.SiteId, err)
			continue
		}
		added++
	}

	if len(addMsg.Peers) == 1 {
		if added == 1 {
			logger.Info("Successfully added peer for site %d", addMsg.Peers[0].SiteId)
		}
	} else {
		logger.Info("Added %d of %d peers from batched add-peer message", added, len(addMsg.Peers))
	}
}

// peerAddData is one site in an olm/wg/peer/add message.
type peerAddData struct {
	peers.SiteConfig
	ChainId string `json:"chainId"`
}

func (o *Olm) handleWgPeerRemove(msg websocket.WSMessage) {
	logger.Debug("Received remove-peer message: %v", msg.Data)

	// Check if tunnel is still running
	if !o.tunnelRunning {
		logger.Debug("Tunnel stopped, ignoring remove-peer message")
		return
	}

	// Check if connection setup is complete
	if !o.registered {
		logger.Warn("Not connected, ignoring remove-peer message")
		return
	}

	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring remove-peer message: peerManager is nil (shutdown in progress)")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling data: %v", err)
		return
	}

	var removeData peers.PeerRemove
	if err := json.Unmarshal(jsonData, &removeData); err != nil {
		logger.Error("Error unmarshaling remove data: %v", err)
		return
	}

	if err := pm.RemovePeer(removeData.SiteId); err != nil {
		logger.Error("Failed to remove peer: %v", err)
		return
	}

	// Remove any exit nodes associated with this peer from hole punching
	if o.holePunchManager != nil {
		removed := o.holePunchManager.RemoveExitNodesByPeer(removeData.SiteId)
		if removed > 0 {
			logger.Info("Removed %d exit nodes associated with peer %d from hole punch rotation", removed, removeData.SiteId)
		}
	}

	logger.Info("Successfully removed peer for site %d", removeData.SiteId)
}

func (o *Olm) handleWgPeerUpdate(msg websocket.WSMessage) {
	logger.Debug("Received update-peer message: %v", msg.Data)

	// Check if tunnel is still running
	if !o.tunnelRunning {
		logger.Debug("Tunnel stopped, ignoring update-peer message")
		return
	}

	// Check if connection setup is complete
	if !o.registered {
		logger.Warn("Not connected, ignoring update-peer message")
		return
	}

	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring update-peer message: peerManager is nil (shutdown in progress)")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling data: %v", err)
		return
	}

	var updateData peers.SiteConfig
	if err := json.Unmarshal(jsonData, &updateData); err != nil {
		logger.Error("Error unmarshaling update data: %v", err)
		return
	}

	// Get existing peer from PeerManager
	existingPeer, exists := pm.GetPeer(updateData.SiteId)
	if !exists {
		logger.Warn("Peer with site ID %d not found", updateData.SiteId)
		return
	}

	// Create updated site config by merging with existing data
	siteConfig := existingPeer

	if updateData.Endpoint != "" {
		siteConfig.Endpoint = updateData.Endpoint
	}
	if updateData.RelayEndpoint != "" {
		siteConfig.RelayEndpoint = updateData.RelayEndpoint
	}
	if updateData.PublicKey != "" {
		siteConfig.PublicKey = updateData.PublicKey
	}
	if updateData.ServerIP != "" {
		siteConfig.ServerIP = updateData.ServerIP
	}
	if updateData.ServerPort != 0 {
		siteConfig.ServerPort = updateData.ServerPort
	}
	if updateData.RemoteSubnets != nil {
		siteConfig.RemoteSubnets = updateData.RemoteSubnets
	}
	if updateData.Aliases != nil {
		siteConfig.Aliases = updateData.Aliases
	}

	if err := pm.UpdatePeer(siteConfig); err != nil {
		logger.Error("Failed to update peer: %v", err)
		return
	}

	// If the endpoint changed, trigger holepunch to refresh NAT mappings
	if updateData.Endpoint != "" && updateData.Endpoint != existingPeer.Endpoint {
		logger.Info("Endpoint changed for site %d, triggering holepunch to refresh NAT mappings", updateData.SiteId)
		if o.holePunchManager != nil {
			o.triggerHolePunch()
			o.holePunchManager.ResetServerHolepunchInterval()
		}
	}

	logger.Info("Successfully updated peer for site %d", updateData.SiteId)
}

func (o *Olm) handleWgPeerRelay(msg websocket.WSMessage) {
	logger.Debug("Received relay-peer message: %v", msg.Data)

	// Check if peerManager is still valid (may be nil during shutdown)
	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring relay message: peerManager is nil (shutdown in progress)")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling data: %v", err)
		return
	}

	var relayData struct {
		peers.RelayPeerData
		ChainId  string   `json:"chainId"`
		ChainIds []string `json:"chainIds"`
	}
	if err := json.Unmarshal(jsonData, &relayData); err != nil {
		logger.Error("Error unmarshaling relay data: %v", err)
		return
	}

	siteIds := relayData.SiteIds
	relayEndpoints := relayData.RelayEndpoints
	chainIds := relayData.ChainIds
	if len(siteIds) == 0 {
		siteIds = []int{relayData.SiteId}
		relayEndpoints = []string{relayData.RelayEndpoint}
		chainIds = []string{relayData.ChainId}
	}

	// Stop the retries first: the per-site work below takes a while for a
	// batch of thousands, and this runs on the websocket read loop.
	if monitor := pm.GetPeerMonitor(); monitor != nil {
		cancelChains(chainIds, len(siteIds), monitor.CancelRelaySend)
	}

	resolve := o.endpointResolver()
	for i, siteId := range siteIds {
		var relayEndpoint string
		if i < len(relayEndpoints) {
			relayEndpoint = relayEndpoints[i]
		}

		primaryRelay, err := resolve(relayEndpoint)
		if err != nil {
			logger.Error("Failed to resolve primary relay endpoint for site %d: %v", siteId, err)
			continue
		}

		// Update HTTP server to mark this peer as using relay
		o.apiServer.UpdatePeerRelayStatus(siteId, relayEndpoint, true)

		pm.RelayPeer(siteId, primaryRelay, relayData.RelayPort)
	}
}

// cancelChains acknowledges the chainId of each of a reply's sites. A site
// without one (a reply from an older server) gets the empty chainId, which
// cancels everything pending.
func cancelChains(chainIds []string, sites int, cancel func(chainId string)) {
	for i := 0; i < sites; i++ {
		var chainId string
		if i < len(chainIds) {
			chainId = chainIds[i]
		}
		cancel(chainId)
		if chainId == "" {
			return // everything is cancelled already
		}
	}
}

// endpointResolver returns a resolver that looks each endpoint up once, for a
// batched reply where thousands of sites share a handful of relay hosts.
func (o *Olm) endpointResolver() func(endpoint string) (string, error) {
	type result struct {
		addr string
		err  error
	}
	cache := make(map[string]result)
	return func(endpoint string) (string, error) {
		if r, ok := cache[endpoint]; ok {
			return r.addr, r.err
		}
		addr, err := util.ResolveDomainUpstream(endpoint, o.tunnelConfig.PublicDNS)
		cache[endpoint] = result{addr, err}
		return addr, err
	}
}

func (o *Olm) handleWgPeerUnrelay(msg websocket.WSMessage) {
	logger.Debug("Received unrelay-peer message: %v", msg.Data)

	// Check if peerManager is still valid (may be nil during shutdown)
	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring unrelay message: peerManager is nil (shutdown in progress)")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling data: %v", err)
		return
	}

	var relayData struct {
		peers.UnRelayPeerData
		ChainId  string   `json:"chainId"`
		ChainIds []string `json:"chainIds"`
	}
	if err := json.Unmarshal(jsonData, &relayData); err != nil {
		logger.Error("Error unmarshaling relay data: %v", err)
		return
	}

	siteIds := relayData.SiteIds
	endpoints := relayData.Endpoints
	chainIds := relayData.ChainIds
	if len(siteIds) == 0 {
		siteIds = []int{relayData.SiteId}
		endpoints = []string{relayData.Endpoint}
		chainIds = []string{relayData.ChainId}
	}

	if monitor := pm.GetPeerMonitor(); monitor != nil {
		cancelChains(chainIds, len(siteIds), monitor.CancelRelaySend)
	}

	resolve := o.endpointResolver()
	for i, siteId := range siteIds {
		var endpoint string
		if i < len(endpoints) {
			endpoint = endpoints[i]
		}

		primaryRelay, err := resolve(endpoint)
		if err != nil {
			logger.Warn("Failed to resolve primary relay endpoint for site %d: %v", siteId, err)
		}

		// Update HTTP server to mark this peer as using relay
		o.apiServer.UpdatePeerRelayStatus(siteId, endpoint, false)

		pm.UnRelayPeer(siteId, primaryRelay)
	}
}

// handleWgPeerPunch handles the server telling this client and some of its sites to hole punch
// each other, to find out if they can connect directly.
func (o *Olm) handleWgPeerPunch(msg websocket.WSMessage) {
	logger.Debug("Received punch-peer message: %v", msg.Data)

	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring punch message: peerManager is nil (shutdown in progress)")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling data: %v", err)
		return
	}

	var punchData peers.UnRelayPeerData // same siteIds and endpoints arrays
	if err := json.Unmarshal(jsonData, &punchData); err != nil {
		logger.Error("Error unmarshaling punch data: %v", err)
		return
	}
	if len(punchData.SiteIds) != len(punchData.Endpoints) {
		logger.Error("Punch message has %d sites but %d endpoints", len(punchData.SiteIds), len(punchData.Endpoints))
		return
	}

	endpoints := make(map[int]string, len(punchData.SiteIds))
	for i, siteId := range punchData.SiteIds {
		endpoints[siteId] = punchData.Endpoints[i]
	}
	pm.ProbePunchedPeers(endpoints)
}

// handleWgPeerLocalEndpoints handles a site reporting new local endpoints, such as an IPv6
// address or a port mapping it just got.
func (o *Olm) handleWgPeerLocalEndpoints(msg websocket.WSMessage) {
	logger.Debug("Received local-endpoints message: %v", msg.Data)

	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring local endpoints message: peerManager is nil (shutdown in progress)")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling data: %v", err)
		return
	}

	var data struct {
		SiteId         int      `json:"siteId"`
		LocalEndpoints []string `json:"localEndpoints"`
	}
	if err := json.Unmarshal(jsonData, &data); err != nil {
		logger.Error("Error unmarshaling local endpoints data: %v", err)
		return
	}

	if err := pm.UpdateLocalEndpoints(data.SiteId, data.LocalEndpoints); err != nil {
		logger.Debug("Ignoring local endpoints: %v", err)
	}
}

// handleWgPeerLocal handles the server's acknowledgement of an "olm/wg/local" message.
// olm already switched the peer to the local endpoint before sending that message (it
// doesn't wait for permission, unlike relay), so all this needs to do is stop the retry
// sender for the given chain.
func (o *Olm) handleWgPeerLocal(msg websocket.WSMessage) {
	logger.Debug("Received local-peer ack message: %v", msg.Data)

	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring local ack message: peerManager is nil (shutdown in progress)")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling data: %v", err)
		return
	}

	var localData struct {
		peers.LocalPeerAckData
		ChainId  string   `json:"chainId"`
		ChainIds []string `json:"chainIds"`
	}
	if err := json.Unmarshal(jsonData, &localData); err != nil {
		logger.Error("Error unmarshaling local ack data: %v", err)
		return
	}

	chainIds := localData.ChainIds
	if len(chainIds) == 0 {
		chainIds = []string{localData.ChainId}
	}

	if monitor := pm.GetPeerMonitor(); monitor != nil {
		for _, chainId := range chainIds {
			monitor.CancelLocalSend(chainId)
		}
	}
}

// handleWgPeerUnlocal handles the server's acknowledgement of an "olm/wg/unlocal" message.
// Same as handleWgPeerLocal, olm has already fallen back from the local endpoint by the time
// it sends the notification, so this just stops the retry sender.
func (o *Olm) handleWgPeerUnlocal(msg websocket.WSMessage) {
	logger.Debug("Received unlocal-peer ack message: %v", msg.Data)

	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring unlocal ack message: peerManager is nil (shutdown in progress)")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling data: %v", err)
		return
	}

	var localData struct {
		peers.LocalPeerAckData
		ChainId  string   `json:"chainId"`
		ChainIds []string `json:"chainIds"`
	}
	if err := json.Unmarshal(jsonData, &localData); err != nil {
		logger.Error("Error unmarshaling unlocal ack data: %v", err)
		return
	}

	chainIds := localData.ChainIds
	if len(chainIds) == 0 {
		chainIds = []string{localData.ChainId}
	}

	if monitor := pm.GetPeerMonitor(); monitor != nil {
		for _, chainId := range chainIds {
			monitor.CancelLocalSend(chainId)
		}
	}
}

func (o *Olm) handleWgPeerHolepunchAddSite(msg websocket.WSMessage) {
	logger.Debug("Received peer-handshake message: %v", msg.Data)

	// Check if tunnel is still running
	if !o.tunnelRunning {
		logger.Debug("Tunnel stopped, ignoring peer-handshake message")
		return
	}

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling handshake data: %v", err)
		return
	}

	var handshakeData struct {
		SiteId   int    `json:"siteId"`
		ChainId  string `json:"chainId"`
		ExitNode struct {
			PublicKey string `json:"publicKey"`
			Endpoint  string `json:"endpoint"`
			RelayPort uint16 `json:"relayPort"`
		} `json:"exitNode"`
	}

	if err := json.Unmarshal(jsonData, &handshakeData); err != nil {
		logger.Error("Error unmarshaling handshake data: %v", err)
		return
	}

	// Stop the peer init sender for this chain, if any
	if handshakeData.ChainId != "" {
		o.peerSendMu.Lock()
		if stop, ok := o.stopPeerInits[handshakeData.ChainId]; ok {
			stop()
			delete(o.stopPeerInits, handshakeData.ChainId)
		}
		// If this chain was initiated by a DNS-triggered JIT request, clear the
		// pending entry so the site can be re-triggered if needed in the future.
		delete(o.jitPendingSites, handshakeData.SiteId)
		o.peerSendMu.Unlock()
	} else {
		// Stop all of the stopPeerInits
		o.peerSendMu.Lock()
		for _, stop := range o.stopPeerInits {
			stop()
		}
		o.stopPeerInits = make(map[string]func())
		o.peerSendMu.Unlock()
	}

	// Get existing peer from PeerManager
	pm := o.getPeerManager()
	if pm == nil {
		logger.Debug("Ignoring peer-handshake message: peerManager is nil (shutdown in progress)")
		return
	}
	relayPort := handshakeData.ExitNode.RelayPort
	if relayPort == 0 {
		relayPort = 21820 // default relay port
	}

	siteId := handshakeData.SiteId
	exitNode := holepunch.ExitNode{
		Endpoint:  handshakeData.ExitNode.Endpoint,
		RelayPort: relayPort,
		PublicKey: handshakeData.ExitNode.PublicKey,
		SiteIds:   []int{siteId},
	}

	_, exists := pm.GetPeer(siteId)
	if exists {
		// The server sends this for every connected client whenever the site
		// (re)connects, so the peer is usually already here. The site may have
		// moved to a different exit node though, and the relay on that node only
		// learns where to send our traffic from our hole punches. Move the site
		// to the new exit node in the rotation and punch it now, otherwise
		// relaying through it fails until the client restarts.
		if o.setSiteExitNode(siteId, exitNode) {
			logger.Info("Site %d moved to exit node %s, hole punching it", siteId, exitNode.Endpoint)
			o.triggerHolePunch()
			o.holePunchManager.ResetServerHolepunchInterval()
		} else {
			logger.Debug("Peer with site ID %d already added on exit node %s", siteId, exitNode.Endpoint)
		}
		return
	}

	if o.setSiteExitNode(siteId, exitNode) {
		logger.Info("Added exit node %s to holepunch rotation for site %d", exitNode.Endpoint, siteId)
	} else {
		logger.Debug("Exit node %s already in holepunch rotation for site %d", exitNode.Endpoint, siteId)
	}

	o.triggerHolePunch()                              // Trigger immediate hole punch attempt
	o.holePunchManager.ResetServerHolepunchInterval() // start sending immediately again so we fill in the endpoint on the cloud

	// Send handshake acknowledgment back to server with retry, keyed by chainId
	chainId := handshakeData.ChainId
	if chainId == "" {
		chainId = generateChainId()
	}
	o.peerSendMu.Lock()
	stopFunc, _ := o.websocket.SendMessageInterval("olm/wg/server/peer/add", map[string]interface{}{
		"siteId":  handshakeData.SiteId,
		"chainId": chainId,
	}, 2*time.Second, 10)
	o.stopPeerSends[chainId] = peerSender{stop: stopFunc, siteId: handshakeData.SiteId}
	o.peerSendMu.Unlock()

	logger.Info("Initiated handshake for site %d with exit node %s", handshakeData.SiteId, handshakeData.ExitNode.Endpoint)
}

// setSiteExitNode makes exitNode the only exit node in the hole punch rotation
// that lists siteId. The site is taken off any other exit node first, which
// drops that node if no other site uses it. If exitNode is already in the
// rotation for other sites, siteId is added to its SiteIds so removing those
// sites later doesn't drop a node this site still needs. Returns false if the
// rotation already had the site on exitNode only and nothing changed.
func (o *Olm) setSiteExitNode(siteId int, exitNode holepunch.ExitNode) bool {
	hpm := o.holePunchManager
	if hpm == nil {
		return false
	}

	o.exitNodeRotationMu.Lock()
	defer o.exitNodeRotationMu.Unlock()

	onTarget := false
	onOther := false
	for _, node := range hpm.GetExitNodes() {
		if !slices.Contains(node.SiteIds, siteId) {
			continue
		}
		if node.Endpoint == exitNode.Endpoint {
			onTarget = true
		} else {
			onOther = true
		}
	}
	if onTarget && !onOther {
		return false
	}

	if onOther {
		hpm.RemoveExitNodesByPeer(siteId)
	}

	var existing *holepunch.ExitNode
	for _, node := range hpm.GetExitNodes() {
		if node.Endpoint == exitNode.Endpoint {
			existing = &node
			break
		}
	}

	if existing == nil {
		hpm.AddExitNode(exitNode)
		return true
	}

	// AddExitNode won't touch a node that is already there, so swap it for one
	// that also lists this site.
	merged := *existing
	merged.SiteIds = append(slices.Clone(existing.SiteIds), siteId)
	hpm.RemoveExitNode(merged.Endpoint)
	hpm.AddExitNode(merged)
	return true
}

func (o *Olm) handleCancelChain(msg websocket.WSMessage) {
	logger.Debug("Received cancel-chain message: %v", msg.Data)

	jsonData, err := json.Marshal(msg.Data)
	if err != nil {
		logger.Error("Error marshaling cancel-chain data: %v", err)
		return
	}

	var cancelData struct {
		ChainId string `json:"chainId"`
	}
	if err := json.Unmarshal(jsonData, &cancelData); err != nil {
		logger.Error("Error unmarshaling cancel-chain data: %v", err)
		return
	}

	if cancelData.ChainId == "" {
		logger.Warn("Received cancel-chain message with no chainId")
		return
	}

	o.peerSendMu.Lock()
	defer o.peerSendMu.Unlock()

	found := false

	if stop, ok := o.stopPeerInits[cancelData.ChainId]; ok {
		stop()
		delete(o.stopPeerInits, cancelData.ChainId)
		found = true
	}
	// If this chain was a DNS-triggered JIT request, clear the pending entry so
	// the site can be re-triggered on the next DNS lookup.
	for siteId, chainId := range o.jitPendingSites {
		if chainId == cancelData.ChainId {
			delete(o.jitPendingSites, siteId)
			break
		}
	}

	if sender, ok := o.stopPeerSends[cancelData.ChainId]; ok {
		sender.stop()
		delete(o.stopPeerSends, cancelData.ChainId)
		found = true
	}
	if o.peerAddBatch.Cancel(cancelData.ChainId) {
		found = true
	}

	if found {
		logger.Info("Cancelled chain %s", cancelData.ChainId)
	} else {
		logger.Warn("Cancel-chain: no active sender found for chain %s", cancelData.ChainId)
	}
}
