//go:build windows

package olm

import (
	"fmt"
	"net/netip"

	"github.com/fosrl/newt/logger"
	platform "github.com/fosrl/olm/dns/platform"
)

var configurator platform.DNSConfigurator

// SetupDNSOverride configures the system DNS to use the DNS proxy on Windows
// Uses registry-based configuration (automatically extracts interface GUID)
func SetupDNSOverride(interfaceName string, proxyIp netip.Addr) error {
	// Defensively clear any stale DNS state from a previous unclean shutdown
	// before installing the new override.
	if err := CleanupStaleState(interfaceName); err != nil {
		logger.Warn("Pre-setup stale DNS cleanup failed (continuing): %v", err)
	}

	var err error
	configurator, err = platform.NewWindowsDNSConfigurator(interfaceName)
	if err != nil {
		return fmt.Errorf("failed to create Windows DNS configurator: %w", err)
	}

	logger.Info("Using Windows registry DNS configurator for interface: %s", interfaceName)

	// Get current DNS servers before changing
	currentDNS, err := configurator.GetCurrentDNS()
	if err != nil {
		logger.Warn("Could not get current DNS: %v", err)
	} else {
		logger.Info("Current DNS servers: %v", currentDNS)
	}

	// Set new DNS servers to point to our proxy
	newDNS := []netip.Addr{
		proxyIp,
	}

	logger.Info("Setting DNS servers to: %v", newDNS)
	originalDNS, err := configurator.SetDNS(newDNS)
	if err != nil {
		return fmt.Errorf("failed to set DNS: %w", err)
	}

	logger.Info("Original DNS servers backed up: %v", originalDNS)
	return nil
}

// RestoreDNSOverride restores the original DNS configuration
func RestoreDNSOverride() error {
	if configurator == nil {
		logger.Debug("No DNS configurator to restore")
		return nil
	}

	logger.Info("Restoring original DNS configuration")
	if err := configurator.RestoreDNS(); err != nil {
		return fmt.Errorf("failed to restore DNS: %w", err)
	}

	logger.Info("DNS configuration restored successfully")
	return nil
}

// CleanupStaleState removes any stale DNS configuration left over from a previous
// unclean shutdown (e.g., system crash, power loss while tunnel was active).
// This function should be called early during startup, before any network operations,
// to ensure DNS is working properly.
//
// The NameServer value is tied to the interface GUID and goes away with the
// interface, but the NRPT rule is machine-wide and survives reboots. Left
// behind, it sends every DNS query to a proxy that no longer exists.
func CleanupStaleState(interfaceName string) error {
	_ = interfaceName
	if err := platform.RemoveNRPTRule(); err != nil {
		return fmt.Errorf("remove stale NRPT rule: %w", err)
	}
	return nil
}

// OverrideInstalled reports whether the machine-wide part of the DNS override
// (the NRPT rule) is in place. A process that supervises the tunnel can use it
// to find an override left behind by a tunnel that died, and remove it with
// CleanupStaleState.
func OverrideInstalled() bool {
	return platform.NRPTRuleExists()
}

// ForceResetDNS forcibly clears any DNS override state: the in-memory
// override if this process installed one, and the machine-wide NRPT rule
// whichever process installed it.
func ForceResetDNS(interfaceName string) error {
	logger.Info("Forcing DNS reset on Windows (interface=%s)", interfaceName)
	if configurator != nil {
		if err := configurator.RestoreDNS(); err != nil {
			logger.Warn("ForceResetDNS: in-memory restore failed: %v", err)
		}
		configurator = nil
	}
	return CleanupStaleState(interfaceName)
}
