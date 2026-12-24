//go:build linux && !android

package blockpage

import (
	"errors"
	"fmt"
	"os"
)

const (
	// Read by systemd for user sessions (desktop apps).
	nodeEnvironmentD = "/etc/environment.d/90-pangolin-olm.conf"
	// Sourced by login shells (terminal apps).
	nodeProfileD = "/etc/profile.d/pangolin-olm.sh"
)

func publicCAPath() string {
	if os.Geteuid() != 0 {
		return ""
	}
	return "/etc/olm/blockpage-ca.pem"
}

func setNodeCAEnv(path string) error {
	var errs []error
	if dirExists("/etc/environment.d") {
		errs = append(errs, writeFileAtomic(nodeEnvironmentD,
			[]byte(fmt.Sprintf("# Added by olm (Pangolin) so Node apps trust its certificate.\n%s=${%s:-%s}\n", nodeCAEnv, nodeCAEnv, path)), 0o644))
	}
	if dirExists("/etc/profile.d") {
		errs = append(errs, writeFileAtomic(nodeProfileD,
			[]byte(fmt.Sprintf("# Added by olm (Pangolin) so Node apps trust its certificate.\n: \"${%s:=%s}\"\nexport %s\n", nodeCAEnv, path, nodeCAEnv)), 0o644))
	}
	return errors.Join(errs...)
}

func unsetNodeCAEnv(string) error {
	var errs []error
	for _, f := range []string{nodeEnvironmentD, nodeProfileD} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
