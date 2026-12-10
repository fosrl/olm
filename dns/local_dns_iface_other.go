//go:build !linux && !darwin && !windows

package dns

// interfaceBindings is empty on this platform, so local DNS queries are
// sent unbound.
var interfaceBindings []interfaceBinding
