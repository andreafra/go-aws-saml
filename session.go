package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"
)

const (
	backgroundSessionStateFileName = ".go-aws-saml.background.json"
	backgroundSessionLogFileName   = ".go-aws-saml.background.log"
	backgroundAttachPollInterval   = time.Second
)

type backgroundSession struct {
	PID int
	ID  string
}

var backgroundSessionLogWriter io.Writer

func runManagedBackgroundSession(_ io.Reader, _ io.Writer, configPath string, config *Config) error {
	statePath, logPath, err := backgroundSessionPaths()
	if err != nil {
		return err
	}
	var lock *os.File
	for attempt := 0; attempt < 10; attempt++ {
		lock, err = openFileLock(statePath+".lock", false)
		if !lockBusy(err) {
			break
		}
		current, _ := readBackgroundSession(statePath)
		if current != nil {
			return fmt.Errorf("background refresh is already running")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	defer os.Remove(statePath)

	session := backgroundSession{PID: os.Getpid(), ID: newLocalID()}
	stopPath := session.stopPath(statePath)
	defer os.Remove(stopPath)
	logFile, err := openBackgroundLog(logPath)
	if err != nil {
		return err
	}
	defer logFile.Close()
	backgroundSessionLogWriter = logFile
	defer func() { backgroundSessionLogWriter = nil }()
	backgroundSessionLogf("background refresh starting (pid %d)", session.PID)
	if hasPlaintext(config.Credentials) {
		backgroundSessionLogf("IdP secrets are stored in plaintext. Run go-aws-saml --migrate-secrets from a terminal.")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), backgroundDetachSignals()...)
	defer cancel()
	go watchStopRequest(ctx, stopPath, cancel)

	refreshNow := make(chan struct{}, 1)
	checkNow := make(chan struct{}, 1)
	status := newBackgroundStatus(config.Accounts)
	if config.Background.Tray && runtime.GOOS == "windows" {
		stopTray, trayErr := startTray(ctx, status, refreshNow, checkNow, cancel)
		defer stopTray()
		if trayErr != nil {
			backgroundSessionLogf("notification-area icon unavailable: %v", trayErr)
		}
	}
	state, err := json.Marshal(session)
	if err != nil {
		return err
	}
	if err := replacePrivateFile(statePath, state); err != nil {
		return err
	}

	if config.Background.Tray && runtime.GOOS == "windows" {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-checkNow:
					runConnectivityChecks(ctx, *config, status)
				}
			}
		}()
	}
	ticker := time.NewTicker(time.Duration(config.RefreshInterval) * time.Second)
	defer ticker.Stop()
	refresh := func() {
		status.beginRefresh()
		roles, err := performCredentialRefresh(ctx, configPath, *config)
		status.finishRefresh(roles, err)
		if err != nil {
			backgroundSessionLogf("refreshed %d of %d profiles: %v", len(roles), len(config.Accounts), err)
		} else {
			backgroundSessionLogf("refreshed %d profiles", len(roles))
		}
		select {
		case checkNow <- struct{}{}:
		default:
		}
		ticker.Reset(time.Duration(config.RefreshInterval) * time.Second)
	}
	refresh()
	for {
		select {
		case <-ctx.Done():
			backgroundSessionLogf("background refresh stopped")
			return nil
		case <-ticker.C:
			refresh()
		case <-refreshNow:
			refresh()
		}
	}
}

func openBackgroundLog(path string) (*os.File, error) {
	// Start a new log for each owned session. Publish the session only after opening it.
	if err := replacePrivateFile(path, nil); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
}

func watchStopRequest(ctx context.Context, path string, cancel context.CancelFunc) {
	timer := time.NewTicker(250 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if _, err := os.Stat(path); err == nil {
				cancel()
				return
			}
		}
	}
}

func (session backgroundSession) stopPath(statePath string) string {
	return statePath + ".stop-" + session.ID
}

func stopBackgroundSession(stdout io.Writer) error {
	session, err := loadBackgroundSession()
	if err != nil {
		return err
	}
	if session == nil {
		fmt.Fprintln(stdout, "No background refresh is running.")
		return nil
	}
	return stopAttachedSession(stdout, *session)
}

func stopAttachedSession(stdout io.Writer, session backgroundSession) error {
	path, _, err := backgroundSessionPaths()
	if err != nil {
		return err
	}
	marker := session.stopPath(path)
	if err := replacePrivateFile(marker, nil); err != nil {
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		current, err := loadBackgroundSession()
		if err != nil {
			return err
		}
		if current == nil || current.ID != session.ID {
			_ = os.Remove(marker)
			fmt.Fprintln(stdout, "Background refresh stopped.")
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("background refresh has not stopped yet")
}

func reattachBackgroundSession(stdin io.Reader, stdout io.Writer, configPath string) (bool, error) {
	session, err := loadBackgroundSession()
	if err != nil || session == nil {
		return false, err
	}
	return true, attachToBackgroundSession(stdin, stdout, configPath, *session)
}

func backgroundSessionPaths() (string, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	return filepath.Join(home, backgroundSessionStateFileName), filepath.Join(home, backgroundSessionLogFileName), nil
}

func loadBackgroundSession() (*backgroundSession, error) {
	statePath, _, err := backgroundSessionPaths()
	if err != nil {
		return nil, err
	}
	lock, err := openFileLock(statePath+".lock", false)
	if err == nil {
		// A stale record never owns the lock and cannot identify an active worker.
		defer lock.Close()
		if err := os.Remove(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, nil
	}
	if !lockBusy(err) {
		return nil, err
	}
	return readBackgroundSession(statePath)
}

func readBackgroundSession(statePath string) (*backgroundSession, error) {
	data, err := os.ReadFile(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var session backgroundSession
	if json.Unmarshal(data, &session) != nil || !validLocalID(session.ID) || session.PID <= 0 {
		return nil, nil
	}
	return &session, nil
}

func attachToBackgroundSession(stdin io.Reader, stdout io.Writer, configPath string, session backgroundSession) error {
	_, logPath, err := backgroundSessionPaths()
	if err != nil {
		return err
	}
	logFile, err := os.Open(logPath)
	if err != nil {
		return err
	}
	defer logFile.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), backgroundDetachSignals()...)
	defer cancel()

	var keyTicks <-chan time.Time
	instructions := "Ctrl+C to detach"
	terminal, interactive := terminalInput(stdin)
	if interactive {
		restore, err := enableRawTerminal(terminal)
		if err != nil {
			return err
		}
		if restore != nil {
			defer restore()
		}
		keyTicker := time.NewTicker(50 * time.Millisecond)
		defer keyTicker.Stop()
		keyTicks = keyTicker.C
		instructions = "p for tenant menu, d or Ctrl+C to detach, q to stop background refresh"
	}
	showAttachHelp := func() error {
		_, err := fmt.Fprintf(stdout, "Reattached to background refresh (pid %d). %s.\n", session.PID, instructions)
		return err
	}
	if err := showAttachHelp(); err != nil {
		return err
	}
	if _, err := io.Copy(stdout, logFile); err != nil {
		return err
	}
	ticker := time.NewTicker(backgroundAttachPollInterval)
	defer ticker.Stop()
	detached := func() error {
		_, err := fmt.Fprintln(stdout, "\nDetached from background refresh.")
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return detached()
		case <-keyTicks:
			key, err := readAttachedTerminalKey(terminal)
			if errors.Is(err, io.EOF) {
				return detached()
			}
			if err != nil {
				return err
			}
			switch key {
			case 'd', 'D', 3:
				return detached()
			case 'q', 'Q':
				return stopAttachedSession(stdout, session)
			case 'p', 'P':
				result, err := runAttachedTenantMenu(stdin, stdout, configPath)
				if err != nil {
					fmt.Fprintln(stdout, err)
				}
				if result.detach {
					return detached()
				}
				if result.quit {
					return errors.Join(err, stopAttachedSession(stdout, session))
				}
				if err := showAttachHelp(); err != nil {
					return err
				}
			}
		case <-ticker.C:
			if _, err := io.Copy(stdout, logFile); err != nil {
				return err
			}
			current, err := loadBackgroundSession()
			if err != nil {
				return err
			}
			if current == nil || current.ID != session.ID {
				_, err := fmt.Fprintln(stdout, "Background refresh exited.")
				return err
			}
		}
	}
}

func runAttachedTenantMenu(stdin io.Reader, stdout io.Writer, configPath string) (defaultProfileSelectionResult, error) {
	config, err := readConfigFile(configPath)
	if err != nil {
		return defaultProfileSelectionResult{}, err
	}
	result, err := chooseDefaultProfile(stdin, stdout, &config, true)
	if err != nil || !result.changed {
		return result, err
	}
	if err := saveDefaultProfile(configPath, config); err != nil {
		return result, err
	}
	_, err = fmt.Fprintf(stdout, "Saved credentials.default = %q. The default profile updates when that account next refreshes successfully.\n", config.Credentials.DefaultProfile)
	return result, err
}

func backgroundSessionLogf(format string, args ...any) {
	if backgroundSessionLogWriter != nil {
		fmt.Fprintf(backgroundSessionLogWriter, "%s %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(format, args...))
	}
}
