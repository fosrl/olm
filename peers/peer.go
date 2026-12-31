package peers

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/util"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// defaultRelayPort is the relay port of servers that don't send one.
const defaultRelayPort = 21820

// ConfigurePeer sets up or updates a peer within the WireGuard device.
// If siteConfig.ActiveLocalEndpoint is set, it takes priority over both the relay and the
// public endpoint since it's a directly-reachable address on the site host's local network.
func ConfigurePeer(dev *device.Device, siteConfig SiteConfig, privateKey wgtypes.Key, relay bool, persistentKeepalive int, publicDNS []string) error {
	var siteHost string
	if siteConfig.ActiveLocalEndpoint != "" {
		// Local endpoints are already literal ip:port pairs on the local network, no DNS resolution needed.
		siteHost = siteConfig.ActiveLocalEndpoint
	} else {
		var endpoint string
		if relay && siteConfig.RelayEndpoint != "" {
			// The server sends the relay's host and port separately when it relays a
			// peer, and as host:port when it updates one.
			relayPort := siteConfig.RelayPort
			if relayPort == 0 {
				relayPort = defaultRelayPort
			}
			endpoint = util.WithDefaultPort(siteConfig.RelayEndpoint, int(relayPort))
		} else {
			endpoint = formatEndpoint(siteConfig.Endpoint)
		}
		var err error
		siteHost, err = util.ResolveDomainUpstream(endpoint, publicDNS)
		if err != nil {
			return fmt.Errorf("failed to resolve endpoint for site %d: %v", siteConfig.SiteId, err)
		}
	}

	// Split off the CIDR of the server IP which is just a string and add /32 for the allowed IP
	allowedIp := strings.Split(siteConfig.ServerIP, "/")
	if len(allowedIp) > 1 {
		allowedIp[1] = "32"
	} else {
		allowedIp = append(allowedIp, "32")
	}
	allowedIpStr := strings.Join(allowedIp, "/")

	// Collect all allowed IPs in a slice
	var allowedIPs []string
	allowedIPs = append(allowedIPs, allowedIpStr)

	// Use AllowedIps if available, otherwise fall back to RemoteSubnets for backwards compatibility
	subnetsToAdd := siteConfig.AllowedIps

	// If we have anything to add, process them
	if len(subnetsToAdd) > 0 {
		// Add each subnet
		for _, subnet := range subnetsToAdd {
			subnet = strings.TrimSpace(subnet)
			if subnet != "" {
				allowedIPs = append(allowedIPs, subnet)
			}
		}
	}

	publicKeyHex, err := KeyToHex(siteConfig.PublicKey)
	if err != nil {
		return fmt.Errorf("site %d: %w", siteConfig.SiteId, err)
	}

	// Construct WireGuard config for this peer
	var configBuilder strings.Builder
	configBuilder.WriteString(fmt.Sprintf("public_key=%s\n", publicKeyHex))

	// Add each allowed IP separately
	for _, allowedIP := range allowedIPs {
		configBuilder.WriteString(fmt.Sprintf("allowed_ip=%s\n", allowedIP))
	}

	configBuilder.WriteString(fmt.Sprintf("endpoint=%s\n", siteHost))
	configBuilder.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", persistentKeepalive))

	config := configBuilder.String()
	logger.Debug("Configuring peer with config: %s", config)

	// The private key is added after logging so it never ends up in the logs
	privateKeyConfig := fmt.Sprintf("private_key=%s\n", hex.EncodeToString(privateKey[:]))
	if err := dev.IpcSet(privateKeyConfig + config); err != nil {
		return fmt.Errorf("failed to configure WireGuard peer: %v", err)
	}

	return nil
}

// RemovePeer removes a peer from the WireGuard device
func RemovePeer(dev *device.Device, siteId int, publicKey string) error {
	publicKeyHex, err := KeyToHex(publicKey)
	if err != nil {
		return fmt.Errorf("site %d: %w", siteId, err)
	}

	// Construct WireGuard config to remove the peer
	var configBuilder strings.Builder
	configBuilder.WriteString(fmt.Sprintf("public_key=%s\n", publicKeyHex))
	configBuilder.WriteString("remove=true\n")

	config := configBuilder.String()
	logger.Debug("Removing peer with config: %s", config)

	err = dev.IpcSet(config)
	if err != nil {
		return fmt.Errorf("failed to remove WireGuard peer: %v", err)
	}

	return nil
}

// AddAllowedIP adds a single allowed IP to an existing peer without reconfiguring the entire peer
func AddAllowedIP(dev *device.Device, publicKey string, allowedIP string) error {
	publicKeyHex, err := KeyToHex(publicKey)
	if err != nil {
		return err
	}

	var configBuilder strings.Builder
	configBuilder.WriteString(fmt.Sprintf("public_key=%s\n", publicKeyHex))
	configBuilder.WriteString("update_only=true\n")
	configBuilder.WriteString(fmt.Sprintf("allowed_ip=%s\n", allowedIP))

	config := configBuilder.String()
	logger.Debug("Adding allowed IP to peer with config: %s", config)

	err = dev.IpcSet(config)
	if err != nil {
		return fmt.Errorf("failed to add allowed IP to WireGuard peer: %v", err)
	}

	return nil
}

// RemoveAllowedIP removes a single allowed IP from an existing peer by replacing the allowed IPs list
// This requires providing all the allowed IPs that should remain after removal
func RemoveAllowedIP(dev *device.Device, publicKey string, remainingAllowedIPs []string) error {
	publicKeyHex, err := KeyToHex(publicKey)
	if err != nil {
		return err
	}

	var configBuilder strings.Builder
	configBuilder.WriteString(fmt.Sprintf("public_key=%s\n", publicKeyHex))
	configBuilder.WriteString("update_only=true\n")
	configBuilder.WriteString("replace_allowed_ips=true\n")

	// Add each remaining allowed IP
	for _, allowedIP := range remainingAllowedIPs {
		configBuilder.WriteString(fmt.Sprintf("allowed_ip=%s\n", allowedIP))
	}

	config := configBuilder.String()
	logger.Debug("Removing allowed IP from peer with config: %s", config)

	err = dev.IpcSet(config)
	if err != nil {
		return fmt.Errorf("failed to remove allowed IP from WireGuard peer: %v", err)
	}

	return nil
}

// UpdatePersistentKeepalive updates the persistent keepalive interval for a peer without recreating it
func UpdatePersistentKeepalive(dev *device.Device, publicKey string, interval int) error {
	publicKeyHex, err := KeyToHex(publicKey)
	if err != nil {
		return err
	}

	var configBuilder strings.Builder
	configBuilder.WriteString(fmt.Sprintf("public_key=%s\n", publicKeyHex))
	configBuilder.WriteString("update_only=true\n")
	configBuilder.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", interval))

	config := configBuilder.String()
	logger.Debug("Updating persistent keepalive for peer with config: %s", config)

	err = dev.IpcSet(config)
	if err != nil {
		return fmt.Errorf("failed to update persistent keepalive for WireGuard peer: %v", err)
	}

	return nil
}

func formatEndpoint(endpoint string) string {
	return util.WithDefaultPort(endpoint, 51820)
}
