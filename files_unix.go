//go:build linux || darwin

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockFile(file *os.File, wait bool) error {
	flags := unix.LOCK_EX
	if !wait {
		flags |= unix.LOCK_NB
	}
	for {
		err := unix.Flock(int(file.Fd()), flags)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func lockBusy(err error) bool           { return errors.Is(err, unix.EWOULDBLOCK) }
func protectFile(file *os.File) error   { return file.Chmod(0600) }
func replaceFile(from, to string) error { return os.Rename(from, to) }
