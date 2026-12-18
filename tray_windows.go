package main

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmNull          = 0
	wmContextMenu   = 0x007b
	wmRightButtonUp = 0x0205
	wmTray          = 0x8001
	ninSelect       = 0x0400
	ninKeySelect    = 0x0401
	nimAdd          = 0
	nimDelete       = 2
	nimSetVersion   = 4
	menuDisabled    = 3
	menuSeparator   = 0x800
	menuPopup       = 0x10
	trayRefresh     = 1
	trayCheck       = 2
	trayQuit        = 3
)

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	shell32               = windows.NewLazySystemDLL("shell32.dll")
	registerClass         = user32.NewProc("RegisterClassExW")
	unregisterClass       = user32.NewProc("UnregisterClassW")
	createWindow          = user32.NewProc("CreateWindowExW")
	destroyWindow         = user32.NewProc("DestroyWindow")
	registerWindowMessage = user32.NewProc("RegisterWindowMessageW")
	defaultWindowProc     = user32.NewProc("DefWindowProcW")
	getMessage            = user32.NewProc("GetMessageW")
	translateMessage      = user32.NewProc("TranslateMessage")
	dispatchMessage       = user32.NewProc("DispatchMessageW")
	postMessage           = user32.NewProc("PostMessageW")
	postQuitMessage       = user32.NewProc("PostQuitMessage")
	loadIcon              = user32.NewProc("LoadIconW")
	createPopupMenu       = user32.NewProc("CreatePopupMenu")
	destroyMenu           = user32.NewProc("DestroyMenu")
	appendMenu            = user32.NewProc("AppendMenuW")
	trackPopupMenu        = user32.NewProc("TrackPopupMenu")
	getCursorPos          = user32.NewProc("GetCursorPos")
	setForegroundWindow   = user32.NewProc("SetForegroundWindow")
	notifyIcon            = shell32.NewProc("Shell_NotifyIconW")
)

type windowClass struct {
	Size, Style                        uint32
	Proc                               uintptr
	ClassExtra, WindowExtra            int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	SmallIcon                          uintptr
}

type screenPoint struct{ X, Y int32 }

type windowMessage struct {
	Window         uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	Point          screenPoint
	Private        uint32
}

type notificationIcon struct {
	Size                uint32
	Window              uintptr
	ID, Flags, Callback uint32
	Icon                uintptr
	Tip                 [128]uint16
	State, StateMask    uint32
	Info                [256]uint16
	Version             uint32
	InfoTitle           [64]uint16
	InfoFlags           uint32
	GUID                windows.GUID
	BalloonIcon         uintptr
}

func startTray(parent context.Context, status *backgroundStatus, refresh, check chan<- struct{}, quit context.CancelFunc) (func(), error) {
	ctx, cancel := context.WithCancel(parent)
	ready := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runTray(ctx, status, refresh, check, quit, ready)
	}()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	select {
	case err := <-ready:
		return stop, err
	case <-parent.Done():
		stop()
		return func() {}, parent.Err()
	case <-time.After(5 * time.Second):
		stop()
		return func() {}, fmt.Errorf("Windows notification area did not respond")
	}
}

func runTray(ctx context.Context, status *backgroundStatus, refresh, check chan<- struct{}, quit context.CancelFunc, ready chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name := windows.StringToUTF16Ptr("go-aws-saml-tray")
	taskbarName := windows.StringToUTF16Ptr("TaskbarCreated")
	taskbarCreated, _, _ := registerWindowMessage.Call(uintptr(unsafe.Pointer(taskbarName)))
	icon, _, _ := loadIcon.Call(0, 32512)
	var instance windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &instance); err != nil {
		ready <- err
		return
	}

	data := notificationIcon{ID: 1, Flags: 1 | 2 | 4 | 0x80, Callback: wmTray, Icon: icon}
	data.Size = uint32(unsafe.Sizeof(data))
	copy(data.Tip[:], windows.StringToUTF16("go-aws-saml"))
	addIcon := func() bool {
		ok, _, _ := notifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&data)))
		if ok != 0 {
			data.Version = 4
			notifyIcon.Call(nimSetVersion, uintptr(unsafe.Pointer(&data)))
		}
		return ok != 0
	}
	proc := windows.NewCallback(func(hwnd uintptr, message uint32, wparam, lparam uintptr) uintptr {
		switch {
		case message == wmTray:
			switch uint16(lparam) {
			case wmContextMenu, wmRightButtonUp, ninSelect, ninKeySelect:
				switch showTrayMenu(hwnd, status) {
				case trayRefresh:
					queueTrayAction(refresh)
				case trayCheck:
					queueTrayAction(check)
				case trayQuit:
					quit()
				}
			}
			return 0
		case taskbarCreated != 0 && message == uint32(taskbarCreated):
			addIcon()
			return 0
		case message == wmClose:
			notifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&data)))
			destroyWindow.Call(hwnd)
			return 0
		case message == wmDestroy:
			postQuitMessage.Call(0)
			return 0
		default:
			result, _, _ := defaultWindowProc.Call(hwnd, uintptr(message), wparam, lparam)
			return result
		}
	})
	class := windowClass{Proc: proc, Instance: uintptr(instance), ClassName: name}
	class.Size = uint32(unsafe.Sizeof(class))
	atom, _, err := registerClass.Call(uintptr(unsafe.Pointer(&class)))
	if atom == 0 {
		ready <- fmt.Errorf("register tray window: %w", err)
		return
	}
	defer unregisterClass.Call(uintptr(unsafe.Pointer(name)), uintptr(instance))
	hwnd, _, err := createWindow.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)),
		0, 0, 0, 0, 0, 0, 0, uintptr(instance), 0)
	if hwnd == 0 {
		ready <- fmt.Errorf("create tray window: %w", err)
		return
	}
	data.Window = hwnd
	added := addIcon()
	// A temporarily absent Explorer can deliver TaskbarCreated later.
	if added {
		ready <- nil
	} else {
		ready <- fmt.Errorf("waiting for Windows Explorer")
	}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			postMessage.Call(hwnd, wmClose, 0, 0)
		case <-finished:
		}
	}()
	var message windowMessage
	for {
		result, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if int32(result) <= 0 {
			return
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&message)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
	}
}

func queueTrayAction(action chan<- struct{}) {
	select {
	case action <- struct{}{}:
	default:
	}
}

func showTrayMenu(hwnd uintptr, status *backgroundStatus) uintptr {
	display, profiles := status.lines()
	menu, _, _ := createPopupMenu.Call()
	if menu == 0 {
		return 0
	}
	defer destroyMenu.Call(menu)
	addMenuText(menu, menuDisabled, 0, display)
	appendMenu.Call(menu, menuSeparator, 0, 0)
	addMenuGroup(menu, "AWS profiles", profiles)
	appendMenu.Call(menu, menuSeparator, 0, 0)
	addMenuText(menu, 0, trayRefresh, "Refresh now")
	addMenuText(menu, 0, trayCheck, "Check connections")
	addMenuText(menu, 0, trayQuit, "Quit")
	var cursor screenPoint
	getCursorPos.Call(uintptr(unsafe.Pointer(&cursor)))
	setForegroundWindow.Call(hwnd)
	const returnCommand = 0x100
	const rightButton = 2
	command, _, _ := trackPopupMenu.Call(menu, returnCommand|rightButton,
		uintptr(cursor.X), uintptr(cursor.Y), 0, hwnd, 0)
	postMessage.Call(hwnd, wmNull, 0, 0)
	return command
}

func addMenuGroup(menu uintptr, title string, lines []string) {
	submenu, _, _ := createPopupMenu.Call()
	if submenu == 0 {
		return
	}
	for _, line := range lines {
		addMenuText(submenu, menuDisabled, 0, line)
	}
	if !addMenuText(menu, menuPopup, submenu, title) {
		destroyMenu.Call(submenu)
	}
}

func addMenuText(menu, flags, id uintptr, value string) bool {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	clean = strings.ReplaceAll(clean, "&", "&&")
	label, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return false
	}
	ok, _, _ := appendMenu.Call(menu, flags, id, uintptr(unsafe.Pointer(label)))
	return ok != 0
}
