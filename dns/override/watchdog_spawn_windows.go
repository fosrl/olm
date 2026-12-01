//go:build windows

package olm

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/fosrl/newt/logger"
	"golang.org/x/sys/windows"
)

// SpawnWatchdog launches the watchdog subprocess detached from the parent's
// console, so closing the terminal or killing the parent does not take it
// down too. The returned *exec.Cmd is the handle the parent should call
// StopWatchdog on during clean shutdown.
//
// The spawned process is invoked as:
//
//	<Executable> <Subcommand...> --parent-pid=<ppid> \
//	    --interface=<InterfaceName> [--socket=<SocketPath>]
func SpawnWatchdog(cfg SpawnWatchdogConfig) (*exec.Cmd, error) {
	if cfg.Executable == "" {
		return nil, fmt.Errorf("watchdog: executable is required")
	}
	if len(cfg.Subcommand) == 0 {
		return nil, fmt.Errorf("watchdog: subcommand is required")
	}

	args := append([]string{}, cfg.Subcommand...)
	args = append(args,
		"--parent-pid="+strconv.Itoa(os.Getpid()),
		"--interface="+cfg.InterfaceName,
	)
	if cfg.SocketPath != "" {
		args = append(args, "--socket="+cfg.SocketPath)
	}

	logTarget := cfg.LogFile
	if logTarget == "" {
		logTarget = os.DevNull
	}
	logFile, err := os.OpenFile(logTarget, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("watchdog: open log file: %w", err)
	}
	// The child has its own handle once started.
	defer logFile.Close()

	const detached = windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS
	// Leave the parent's job object too, if it has one, so closing the job
	// does not kill the watchdog with the parent. A job that forbids
	// breakaway makes CreateProcess fail, so try again without it.
	cmd, err := startWatchdog(cfg.Executable, args, logFile, detached|windows.CREATE_BREAKAWAY_FROM_JOB)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		logger.Debug("DNS watchdog: job object forbids breakaway, starting inside it")
		cmd, err = startWatchdog(cfg.Executable, args, logFile, detached)
	}
	if err != nil {
		return nil, fmt.Errorf("watchdog: start: %w", err)
	}

	logger.Info("DNS watchdog spawned (pid=%d, exe=%s)", cmd.Process.Pid, cfg.Executable)
	return cmd, nil
}

func startWatchdog(executable string, args []string, logFile *os.File, flags uint32) (*exec.Cmd, error) {
	cmd := exec.Command(executable, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: flags,
		HideWindow:    true,
	}
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

// StopWatchdog ends the watchdog. Windows has no SIGTERM, and the watchdog
// holds no state that needs a clean exit, so it is killed. Safe to call with
// a nil cmd.
func StopWatchdog(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if err := cmd.Process.Kill(); err != nil {
		logger.Debug("DNS watchdog kill failed (pid=%d): %v", pid, err)
	}
	go func() {
		_ = cmd.Wait()
		logger.Debug("DNS watchdog (pid=%d) reaped", pid)
	}()
}
