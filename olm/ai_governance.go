package olm

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/olm/aigov"
	"github.com/fosrl/olm/api"
	"github.com/fosrl/olm/dns"
	"github.com/fosrl/olm/websocket"
)

// handleAIPolicy handles "olm/ai/policy": the AI apps this device's roles
// block or regulate. Every message replaces the whole policy, and one with no
// apps clears it. Governed hosts resolve to the DNS proxy, whose TLS server
// (shared with the block page) hands their requests to the aigov handler.
func (o *Olm) handleAIPolicy(msg websocket.WSMessage) {
	if !o.tunnelRunning {
		logger.Debug("Tunnel is no longer running, ignoring AI policy")
		return
	}
	p, err := aigov.DecodePolicy(msg.Data)
	if err != nil {
		logger.Error("Invalid AI policy message: %v", err)
		return
	}
	if len(p.Apps) == 0 {
		p = nil
	}

	o.aiMu.Lock()
	o.aiPolicy = p
	o.aiMu.Unlock()

	o.blocklistMu.Lock()
	proxy := o.dnsProxy
	o.blocklistMu.Unlock()

	o.syncAIHandler()
	if proxy != nil {
		// May add the CA to the trust store; off the websocket pump.
		go o.applyBlockPage(proxy)
	}
	if p == nil {
		logger.Info("AI governance policy cleared")
	} else {
		logger.Info("AI governance policy %s: %d apps", p.Version, len(p.Apps))
	}
}

// aiGovHandler returns the handler for governed AI traffic, creating it on
// first use. It lives as long as the Olm and reaches origins through the
// current DNS proxy.
func (o *Olm) aiGovHandler() *aigov.Handler {
	o.aiMu.Lock()
	defer o.aiMu.Unlock()
	if o.aiHandler == nil {
		o.aiHandler = aigov.NewHandler(o.resolveUpstream)
		o.aiHandler.SetApprovalRequester(o.sendAIApprovalRequest)
	}
	return o.aiHandler
}

func (o *Olm) resolveUpstream(ctx context.Context, host string) ([]netip.Addr, error) {
	o.blocklistMu.Lock()
	proxy := o.dnsProxy
	o.blocklistMu.Unlock()
	if proxy == nil {
		return nil, errors.New("DNS proxy is not running")
	}
	return proxy.ResolveUpstream(ctx, host)
}

// syncAIHandler gives the handler the stored policy and turns event
// reporting on or off to match it.
func (o *Olm) syncAIHandler() {
	h := o.aiGovHandler()

	o.aiMu.Lock()
	p := o.aiPolicy
	logOn := p != nil && p.LogEvents
	logChanged := logOn != o.aiLogEvents
	o.aiLogEvents = logOn
	o.aiMu.Unlock()

	eng := h.SetPolicy(p)
	if eng != nil {
		for _, problem := range eng.Problems {
			logger.Warn("AI governance: skipped %s", problem)
		}
	}
	if logChanged {
		if logOn {
			h.SetEventLog(aigov.NewEventLog(o.sendAIEventLog))
		} else {
			h.SetEventLog(nil)
		}
	}
}

// setupAIGovernance connects a fresh DNS proxy to the handler. The caller
// starts the TLS server (applyBlockPage).
func (o *Olm) setupAIGovernance(proxy *dns.DNSProxy) {
	o.apiServer.SetAIGovernanceProvider(o.aiGovernanceStatus)
	o.syncAIHandler()
	proxy.SetInterceptor(o.aiGovHandler().Intercepts)
}

// aiGovernanceInUse reports whether the policy names any host to intercept.
func (o *Olm) aiGovernanceInUse() bool {
	return o.aiGovHandler().Engine().HostCount() > 0
}

// clearAIGovernance drops the policy when the tunnel goes down.
func (o *Olm) clearAIGovernance() {
	o.aiMu.Lock()
	o.aiPolicy = nil
	o.aiLogEvents = false
	h := o.aiHandler
	o.aiMu.Unlock()
	if h != nil {
		h.SetPolicy(nil)
		h.SetEventLog(nil)
		h.Close()
	}
	o.apiServer.SetAIGovernanceProvider(nil)
}

func (o *Olm) sendAIEventLog(data string) error {
	if o.websocket == nil {
		return fmt.Errorf("not connected")
	}
	return o.websocket.SendMessageNoLog("olm/ai/eventlog", map[string]interface{}{
		"compressed": data,
	})
}

func (o *Olm) sendAIApprovalRequest(appID string) {
	if o.websocket == nil {
		return
	}
	if err := o.websocket.SendMessage("olm/ai/approval/request", map[string]interface{}{
		"appId": appID,
	}); err != nil {
		logger.Warn("Failed to request approval for %s: %v", appID, err)
	}
}

// aiGovernanceStatus reports AI governance for the local API, or nil while
// there is no policy.
func (o *Olm) aiGovernanceStatus() *api.AIGovernanceStatus {
	o.aiMu.Lock()
	p := o.aiPolicy
	o.aiMu.Unlock()
	if p == nil {
		return nil
	}
	st := &api.AIGovernanceStatus{Apps: len(p.Apps), PolicyVersion: p.Version}
	if o.olmConfig.DisableBlockPage {
		st.Error = "the block page server is disabled in the client configuration"
		return st
	}
	if !o.blockPageMu.TryLock() {
		st.Error = "checking the block page certificate"
		return st
	}
	defer o.blockPageMu.Unlock()
	st.Active = o.blockPageServer != nil
	if !st.Active && o.blockPage != nil {
		if ms := o.blockPage.Status(); ms.Error != "" {
			st.Error = ms.Error
		} else {
			st.Error = "the block page certificate is not trusted"
		}
	}
	return st
}
