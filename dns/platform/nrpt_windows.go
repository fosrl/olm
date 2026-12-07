//go:build windows

package dns

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/fosrl/newt/logger"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Windows sends a query to the DNS servers of every adapter at once and uses
// the first positive answer. Setting NameServer on the tunnel adapter alone is
// not enough: when the proxy answers NXDOMAIN for a blocked name, Windows waits
// for the physical adapter's servers and hands their answer to the
// application. An NRPT rule for the root namespace makes the DNS Client send
// every name to the proxy and to nothing else. nslookup does not go through the
// DNS Client, which is why it showed NXDOMAIN while browsers still loaded the
// site.

const (
	nrptLocalPath = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptGPPath    = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`

	// nrptRuleKey is fixed so a rule left behind by a crash can be found and
	// removed by any later process.
	nrptRuleKey = `{4B8EABA6-0271-4B4C-884D-F59331D37E50}`

	nrptRootNamespace = "."
	// nrptConfigGenericDNSServers is NRPT_CONFIG_OPTIONS_GENERIC_DNS_SERVERS:
	// the rule names the DNS servers to use for its namespace.
	nrptConfigGenericDNSServers = 0x8
	nrptRuleVersion             = 2
)

// setNRPTRule routes every DNS name to servers.
func setNRPTRule(servers []netip.Addr) error {
	if len(servers) == 0 {
		return fmt.Errorf("no DNS servers provided")
	}
	list := make([]string, len(servers))
	for i, s := range servers {
		list[i] = s.String()
	}

	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptLocalPath+`\`+nrptRuleKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("create NRPT rule key: %w", err)
	}
	defer closeKey(key)

	if err := key.SetDWordValue("Version", nrptRuleVersion); err != nil {
		return fmt.Errorf("set NRPT Version: %w", err)
	}
	if err := key.SetStringsValue("Name", []string{nrptRootNamespace}); err != nil {
		return fmt.Errorf("set NRPT Name: %w", err)
	}
	if err := key.SetStringValue("GenericDNSServers", strings.Join(list, ";")); err != nil {
		return fmt.Errorf("set NRPT GenericDNSServers: %w", err)
	}
	if err := key.SetDWordValue("ConfigOptions", nrptConfigGenericDNSServers); err != nil {
		return fmt.Errorf("set NRPT ConfigOptions: %w", err)
	}
	if err := key.SetStringValue("IPSECCARestriction", ""); err != nil {
		return fmt.Errorf("set NRPT IPSECCARestriction: %w", err)
	}

	if groupPolicyNRPTActive() {
		logger.Warn("NRPT rules are set by Group Policy on this machine, so Windows ignores olm's local NRPT rule; blocked names may still resolve through other adapters")
	}

	reloadDNSClient()
	return nil
}

// RemoveNRPTRule deletes olm's NRPT rule if one exists. It is safe to call
// from any process running with administrator rights, and when there is no
// rule.
func RemoveNRPTRule() error {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, nrptLocalPath+`\`+nrptRuleKey)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("delete NRPT rule: %w", err)
	}
	reloadDNSClient()
	return nil
}

// NRPTRuleExists reports whether olm's NRPT rule is installed.
func NRPTRuleExists() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptLocalPath+`\`+nrptRuleKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	closeKey(key)
	return true
}

// groupPolicyNRPTActive reports whether Group Policy supplies NRPT rules. When
// it does, the DNS Client uses those and ignores the local rule table.
func groupPolicyNRPTActive() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptGPPath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false
	}
	defer closeKey(key)
	names, err := key.ReadSubKeyNames(-1)
	return err == nil && len(names) > 0
}

// reloadDNSClient asks the DNS Client to reread its parameters, which include
// the NRPT, and flushes its cache so answers obtained under the old rules are
// not reused. Both are best effort.
func reloadDNSClient() {
	if err := paramChangeDNSClient(); err != nil {
		logger.Debug("Could not notify the DNS Client of the NRPT change: %v", err)
	}
	ret, _, _ := dnsFlushResolverCacheFn.Call()
	if ret == 0 {
		logger.Debug("DnsFlushResolverCache failed after NRPT change")
	}
}

func paramChangeDNSClient() error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm)

	name, err := windows.UTF16PtrFromString("Dnscache")
	if err != nil {
		return err
	}
	svc, err := windows.OpenService(scm, name, windows.SERVICE_PAUSE_CONTINUE)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(svc)

	var status windows.SERVICE_STATUS
	return windows.ControlService(svc, windows.SERVICE_CONTROL_PARAMCHANGE, &status)
}
