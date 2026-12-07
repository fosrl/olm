package monitor

import "testing"

func TestSiteBatchSenderCancelSite(t *testing.T) {
	s := NewSiteBatchSender(nil, "olm/wg/server/peer/add", func() bool { return true })
	defer s.Close()

	first := s.Add(1)
	second := s.Add(1)
	other := s.Add(2)

	if !s.CancelSite(1) {
		t.Fatal("CancelSite(1) found nothing pending")
	}
	if s.Cancel(first) || s.Cancel(second) {
		t.Error("site 1 items still pending after CancelSite(1)")
	}
	if !s.Cancel(other) {
		t.Error("CancelSite(1) dropped site 2's item")
	}
	if s.CancelSite(1) {
		t.Error("CancelSite(1) reported pending items twice")
	}
}

func TestSiteBatchSenderNil(t *testing.T) {
	var s *SiteBatchSender
	if s.Add(1) != "" || s.Cancel("x") || s.CancelSite(1) {
		t.Error("nil SiteBatchSender should be a no-op")
	}
	s.Close()
}
