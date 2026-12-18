package main

import (
	"fmt"
	"os"
	"time"
)

func startBackgroundProcess() error {
	session, err := loadBackgroundSession()
	if err != nil || session != nil {
		return err
	}
	statePath, _, err := backgroundSessionPaths()
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer devNull.Close()

	process, err := os.StartProcess(executable, []string{executable, "--background-run"}, &os.ProcAttr{
		Files: []*os.File{devNull, devNull, devNull}, Sys: backgroundSysProcAttr(),
	})
	if err != nil {
		return fmt.Errorf("start background refresh: %w", err)
	}
	defer releaseBackgroundProcess(process)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		session, err := readBackgroundSession(statePath)
		if err != nil {
			return err
		}
		if session != nil {
			return nil
		}
		alive, err := processRunning(process.Pid)
		if err != nil {
			return err
		}
		if !alive {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	return fmt.Errorf("background refresh did not report startup; check %s", backgroundSessionLogFileName)
}
