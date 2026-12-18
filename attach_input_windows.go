package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var readConsoleInput = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleInputW")

// The KEY_EVENT_RECORD member of an INPUT_RECORD. The other members of
// the union are ignored.
type consoleInputRecord struct {
	eventType    uint16
	_            uint16
	keyDown      int32
	repeatCount  uint16
	virtualKey   uint16
	scanCode     uint16
	character    uint16
	controlState uint32
}

func readAttachedTerminalKey(terminal *os.File) (rune, error) {
	handle := windows.Handle(terminal.Fd())
	var pending uint32
	if err := windows.GetNumberOfConsoleInputEvents(handle, &pending); err != nil {
		return 0, fmt.Errorf("check console input: %w", err)
	}
	const keyEvent = 1
	for range min(pending, 32) {
		var record consoleInputRecord
		var count uint32
		result, _, err := readConsoleInput.Call(uintptr(handle), uintptr(unsafe.Pointer(&record)), 1, uintptr(unsafe.Pointer(&count)))
		if result == 0 {
			return 0, fmt.Errorf("read console input: %w", err)
		}
		if count == 1 && record.eventType == keyEvent && record.keyDown != 0 && record.character != 0 {
			return rune(record.character), nil
		}
	}
	return 0, nil
}
