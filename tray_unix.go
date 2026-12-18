//go:build linux || darwin

package main

import (
	"context"
	"fmt"
)

func startTray(_ context.Context, _ *backgroundStatus, _, _ chan<- struct{}, _ context.CancelFunc) (func(), error) {
	return func() {}, fmt.Errorf("the notification-area icon is available on Windows")
}
