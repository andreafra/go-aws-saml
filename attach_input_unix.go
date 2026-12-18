//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func readAttachedTerminalKey(terminal *os.File) (rune, error) {
	fd := int(terminal.Fd())
	events := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	count, err := unix.Poll(events, 0)
	if errors.Is(err, unix.EINTR) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("check terminal input: %w", err)
	}
	if count == 0 {
		return 0, nil
	}
	var key [1]byte
	n, err := unix.Read(fd, key[:])
	if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read terminal input: %w", err)
	}
	if n == 0 {
		return 0, io.EOF
	}
	return rune(key[0]), nil
}
