package main

import (
	"fmt"
	"io"
	"time"

	"example.com/secure-executor/internal/ws"
)

// lifecycle loads the configuration and the projects for the commands that drive the containers or the executor.
func lifecycle(stdout io.Writer) (*ws.Executor, *ws.Projects, error) {
	cfg, err := ws.LoadConfig(mustConfigPath())
	if err != nil {
		return nil, nil, err
	}
	if cfg.Executor == ws.ExecutorHost {
		return nil, nil, ws.ErrHostMode
	}
	ps, err := ws.LoadProjects(cfg)
	if err != nil {
		return nil, nil, err
	}
	return &ws.Executor{Cfg: cfg, RT: ws.Podman{}, Out: stdout, Now: time.Now}, ps, nil
}

// withExecutor wraps a command that works on the containers or the executor.
func withExecutor(f func(x *ws.Executor, ps *ws.Projects, args []string) error) func([]string, io.Writer, io.Writer) error {
	return func(args []string, stdout, _ io.Writer) error {
		x, ps, err := lifecycle(stdout)
		if err != nil {
			return err
		}
		return f(x, ps, args)
	}
}

func startAll(x *ws.Executor, ps *ws.Projects) error {
	if err := x.StartShared(); err != nil {
		return err
	}
	if len(ps.List) > 0 {
		fmt.Fprintln(x.Out, "executor and proxy running; open a project with «ws claude PROJECT» (ws project list)")
		return nil
	}
	fmt.Fprintln(x.Out, "executor and proxy running; no projects yet:\n"+ws.StartSteps("PROJECT", ws.ManifestFile, "OWNER/REPO"))
	return nil
}

// noArgs wraps a command that takes no arguments.
func noArgs(name string, f func(x *ws.Executor, ps *ws.Projects) error) func([]string, io.Writer, io.Writer) error {
	return withExecutor(func(x *ws.Executor, ps *ws.Projects, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("%s takes no arguments", name)
		}
		return f(x, ps)
	})
}

var (
	runStart = noArgs("start", startAll)
	runStop  = noArgs("stop", func(x *ws.Executor, _ *ws.Projects) error { x.StopAll(); return nil })
	runRm    = noArgs("rm", func(x *ws.Executor, _ *ws.Projects) error {
		x.RemoveAll()
		fmt.Fprintln(x.Out, "containers removed (volumes and networks kept)")
		return nil
	})
	runRestart = noArgs("restart", func(x *ws.Executor, ps *ws.Projects) error {
		x.StopAll()
		return startAll(x, ps)
	})
	runRecreate = noArgs("recreate", func(x *ws.Executor, ps *ws.Projects) error {
		x.RemoveAll()
		if err := startAll(x, ps); err != nil {
			return err
		}
		x.PruneImages()
		return nil
	})
	runLogs = withExecutor(func(x *ws.Executor, ps *ws.Projects, args []string) error {
		if len(args) > 1 {
			return fmt.Errorf("usage: ws logs [egress|executor|PROJECT]")
		}
		what := ""
		if len(args) == 1 {
			what = args[0]
		}
		name, err := ws.LogTarget(x.Cfg, ps, what)
		if err != nil {
			return err
		}
		return x.RT.Interactive("logs", name)
	})
)
