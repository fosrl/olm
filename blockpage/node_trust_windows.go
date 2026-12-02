//go:build windows

package blockpage

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const machineEnvKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

func publicCAPath() string {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		return ""
	}
	return filepath.Join(programData, "olm", "blockpage-ca.pem")
}

func setNodeCAEnv(path string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnvKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if cur, _, err := k.GetStringValue(nodeCAEnv); err == nil && cur != "" {
		// Set already, by us or by the user.
		return nil
	}
	if err := k.SetStringValue(nodeCAEnv, path); err != nil {
		return err
	}
	broadcastEnvChange()
	return nil
}

func unsetNodeCAEnv(path string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnvKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	cur, _, err := k.GetStringValue(nodeCAEnv)
	if errors.Is(err, registry.ErrNotExist) || cur != path {
		return nil
	}
	if err := k.DeleteValue(nodeCAEnv); err != nil {
		return err
	}
	broadcastEnvChange()
	return nil
}

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	procSendMessageTimeoutW = user32.NewProc("SendMessageTimeoutW")
)

// broadcastEnvChange tells running programs (Explorer, so apps started from
// it) that the environment changed.
func broadcastEnvChange() {
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001a
		smtoAbortIfHung = 0x0002
	)
	env, _ := windows.UTF16PtrFromString("Environment")
	var result uintptr
	_, _, _ = procSendMessageTimeoutW.Call(hwndBroadcast, wmSettingChange, 0,
		uintptr(unsafe.Pointer(env)), smtoAbortIfHung, 5000, uintptr(unsafe.Pointer(&result)))
}
