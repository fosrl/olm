//go:build windows

package olm

// pidAlive on Windows always reports the parent as alive, so this watchdog
// never resets DNS there. The interface's NameServer goes away with the
// interface, but the NRPT rule does not: a supervising process has to remove
// it after a crash (the desktop client's manager service does, using
// OverrideInstalled and CleanupStaleState).
func pidAlive(pid int) bool {
	_ = pid
	return true
}
