//go:build !windows

package ws

import (
	"os"
	"os/exec"
)

// echoOff turns off the terminal echo with stty and returns how to turn it back on.
func echoOff(in *os.File) (func(), error) {
	stty := func(arg string) error {
		c := exec.Command("stty", arg)
		c.Stdin = in
		return c.Run()
	}
	if err := stty("-echo"); err != nil {
		return nil, err
	}
	return func() { _ = stty("echo") }, nil
}
