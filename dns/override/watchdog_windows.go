//go:build windows

package olm

import (
	"errors"
	"sync"

	"golang.org/x/sys/windows"
)

var (
	parentMu     sync.Mutex
	parentPID    int
	parentHandle windows.Handle
)

// pidAlive reports whether the process pid is still running. The first call
// opens a handle to the process and keeps it, so the answer stays about that
// process even if Windows later hands its PID to another one.
func pidAlive(pid int) bool {
	parentMu.Lock()
	defer parentMu.Unlock()

	if parentHandle == 0 || parentPID != pid {
		if parentHandle != 0 {
			_ = windows.CloseHandle(parentHandle)
			parentHandle = 0
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
		if err != nil {
			// The process exists but this one may not open it. Treat it as
			// alive rather than reset DNS under a running tunnel.
			if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				return true
			}
			// ERROR_INVALID_PARAMETER: no process has this PID.
			return false
		}
		parentHandle, parentPID = h, pid
	}

	event, err := windows.WaitForSingleObject(parentHandle, 0)
	if err != nil {
		return true
	}
	return event == uint32(windows.WAIT_TIMEOUT)
}
