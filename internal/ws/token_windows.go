//go:build windows

package ws

import (
	"os"
	"syscall"
)

// enableEchoInput is ENABLE_ECHO_INPUT of the Windows console input mode.
const enableEchoInput = 0x0004

var procSetConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

func setConsoleMode(h syscall.Handle, mode uint32) error {
	if r, _, err := procSetConsoleMode.Call(uintptr(h), uintptr(mode)); r == 0 {
		return err
	}
	return nil
}

// echoOff clears ENABLE_ECHO_INPUT on the console and returns how to restore the previous mode. It fails when stdin
// is not a console (a pipe, or mintty without winpty), like stty does on Unix.
func echoOff(in *os.File) (func(), error) {
	h := syscall.Handle(in.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return nil, err
	}
	if err := setConsoleMode(h, mode&^enableEchoInput); err != nil {
		return nil, err
	}
	return func() { _ = setConsoleMode(h, mode) }, nil
}
