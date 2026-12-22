//go:build darwin && !ios

package blockpage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A LaunchAgent sets the variable in every user session at login; the
// session that is open now gets it directly.
const nodeLaunchAgent = "/Library/LaunchAgents/net.pangolin.olm.node-ca.plist"

func publicCAPath() string {
	if os.Geteuid() != 0 {
		return ""
	}
	return "/Library/Application Support/olm/blockpage-ca.pem"
}

// setIfUnset is the shell snippet that sets the variable for a session
// unless the user already set it.
func setIfUnset(path string) string {
	return fmt.Sprintf(`[ -n "$(/bin/launchctl getenv %s)" ] || /bin/launchctl setenv %s %q`, nodeCAEnv, nodeCAEnv, path)
}

func setNodeCAEnv(path string) error {
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>net.pangolin.olm.node-ca</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>-c</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`, xmlEscape(setIfUnset(path)))
	err := writeFileAtomic(nodeLaunchAgent, []byte(plist), 0o644)
	if uid, ok := consoleUID(); ok {
		err = errors.Join(err, runAsUser(uid, "/bin/sh", "-c", setIfUnset(path)))
	}
	return err
}

func unsetNodeCAEnv(path string) error {
	err := os.Remove(nodeLaunchAgent)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if uid, ok := consoleUID(); ok {
		// Only clear it when it is still ours.
		script := fmt.Sprintf(`[ "$(/bin/launchctl getenv %s)" != %q ] || /bin/launchctl unsetenv %s`, nodeCAEnv, path, nodeCAEnv)
		err = errors.Join(err, runAsUser(uid, "/bin/sh", "-c", script))
	}
	return err
}

// consoleUID is the user logged in at the console, if any.
func consoleUID() (int, bool) {
	info, err := os.Stat("/dev/console")
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return 0, false
	}
	return int(st.Uid), true
}

func runAsUser(uid int, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	full := append([]string{"asuser", strconv.Itoa(uid)}, args...)
	out, err := exec.CommandContext(ctx, "/bin/launchctl", full...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl asuser: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}
