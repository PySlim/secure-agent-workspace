package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"time"

	"example.com/secure-executor/internal/ws"
)

const tfUsage = "tf apply ID                  plan and apply an agent's Terraform change (shows the plan; asks before applying)"

func runTF(args []string, stdout, _ io.Writer) error {
	if len(args) != 2 || args[0] != "apply" {
		return errors.New("usage: ws " + tfUsage)
	}
	cfg, err := loadContainerConfig()
	if err != nil {
		return err
	}
	x := &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now}
	t := &ws.TF{X: x, In: bufio.NewReader(os.Stdin)}
	return t.Apply(args[1])
}
