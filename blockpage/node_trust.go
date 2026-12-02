package blockpage

import (
	"os"
	"path/filepath"

	"github.com/fosrl/newt/logger"
)

// Node.js ignores the system trust store and reads extra roots only from the
// file in NODE_EXTRA_CA_CERTS. Claude Code, OpenCode and Electron apps are
// built on it (or on Bun, which reads the same variable), so olm sets it
// machine-wide to a world-readable copy of the CA. A value the user set is
// left alone.

const nodeCAEnv = "NODE_EXTRA_CA_CERTS"

// syncNodeTrustLocked writes the public copy of the CA and points
// NODE_EXTRA_CA_CERTS at it, once per CA per process. Failures only affect
// Node apps, so they are logged.
func (m *Manager) syncNodeTrustLocked() {
	if m.nodeFor == m.ca {
		return
	}
	m.nodeFor = m.ca
	path := publicCAPath()
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		logger.Warn("Could not write the block page CA for Node apps: %v", err)
		return
	}
	if err := writeFileAtomic(path, m.ca.CertPEM(), 0o644); err != nil {
		logger.Warn("Could not write the block page CA for Node apps: %v", err)
		return
	}
	if err := setNodeCAEnv(path); err != nil {
		logger.Warn("Could not set %s for Node apps: %v", nodeCAEnv, err)
	}
}

// removeNodeTrust undoes syncNodeTrustLocked.
func removeNodeTrust() error {
	path := publicCAPath()
	if path == "" {
		return nil
	}
	err := unsetNodeCAEnv(path)
	if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) && err == nil {
		err = rmErr
	}
	return err
}
