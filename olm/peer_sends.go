package olm

import (
	"time"

	"github.com/fosrl/newt/logger"
)

// peerSender is a retrying olm/wg/server/peer/add sender, remembered by chainId
// in o.stopPeerSends along with the site it is for, so a reply that carries no
// chainId can still stop just that site's sender.
type peerSender struct {
	stop   func()
	siteId int
}

// cancelPeerSendLocked stops the peer/add retries a server reply answers: by
// chainId when the reply carries one, otherwise every sender for siteId (old
// servers don't echo the chainId). Must be called with o.peerSendMu held.
func (o *Olm) cancelPeerSendLocked(chainId string, siteId int) {
	if chainId != "" {
		if sender, ok := o.stopPeerSends[chainId]; ok {
			sender.stop()
			delete(o.stopPeerSends, chainId)
		}
		o.peerAddBatch.Cancel(chainId)
		return
	}

	for id, sender := range o.stopPeerSends {
		if sender.siteId == siteId {
			sender.stop()
			delete(o.stopPeerSends, id)
		}
	}
	o.peerAddBatch.CancelSite(siteId)
}

// holePunchTriggerInterval is the least time between two on-demand hole
// punches. Every peer add asks for one; when thousands of sites are added at
// once, each punch would otherwise resolve every exit node's address and make
// the server rescan all of the client's sites.
const holePunchTriggerInterval = 500 * time.Millisecond

// triggerHolePunch asks for an immediate hole punch to all exit nodes. The
// first request in a quiet period is sent right away; requests that arrive
// while one is in flight or within holePunchTriggerInterval of it collapse
// into a single follow-up punch. It never blocks the caller, which is usually
// the websocket reader.
func (o *Olm) triggerHolePunch() {
	o.holePunchTriggerMu.Lock()
	defer o.holePunchTriggerMu.Unlock()

	if o.holePunchTriggerRunning {
		o.holePunchTriggerAgain = true
		return
	}
	o.holePunchTriggerRunning = true
	go o.runHolePunchTriggers()
}

func (o *Olm) runHolePunchTriggers() {
	for {
		if hpm := o.holePunchManager; hpm != nil {
			if err := hpm.TriggerHolePunch(); err != nil {
				logger.Debug("On-demand hole punch: %v", err)
			}
		}

		time.Sleep(holePunchTriggerInterval)

		o.holePunchTriggerMu.Lock()
		if !o.holePunchTriggerAgain {
			o.holePunchTriggerRunning = false
			o.holePunchTriggerMu.Unlock()
			return
		}
		o.holePunchTriggerAgain = false
		o.holePunchTriggerMu.Unlock()
	}
}
