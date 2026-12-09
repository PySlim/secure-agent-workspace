package main

import (
	"errors"
	"fmt"
	"strings"

	"example.com/secure-executor/internal/ws"
)

func oneID(cmd string, args []string) (string, error) {
	if len(args) != 1 {
		return "", fmt.Errorf("usage: ws %s ID", cmd)
	}
	return args[0], nil
}

const connUsage = "conn list | conn show A | conn enable A | conn disable A | conn rm A\n" +
	"conn add --alias A …          add a connection by hand (prefer the project manifest)"

const grantUsage = "grant [PROJECT] ALIAS OPS | revoke [PROJECT] ALIAS OPS   change the agent's operations by hand"

var (
	runPending = noArgs("pending", func(x *ws.Executor, _ *ws.Projects) error {
		return x.Pending()
	})
	runApprove = withExecutor(func(x *ws.Executor, _ *ws.Projects, args []string) error {
		id, err := oneID("approve", args)
		if err != nil {
			return err
		}
		return x.Decide("approve", id)
	})
	runReject = withExecutor(func(x *ws.Executor, _ *ws.Projects, args []string) error {
		id, err := oneID("reject", args)
		if err != nil {
			return err
		}
		return x.Decide("reject", id)
	})
	runReconcile = withExecutor(func(x *ws.Executor, _ *ws.Projects, args []string) error {
		switch len(args) {
		case 0:
			return x.Reconcile("")
		case 1:
			return x.Reconcile(args[0])
		}
		return errors.New("usage: ws reconcile [ID]")
	})
	runAdmin = withExecutor(func(x *ws.Executor, _ *ws.Projects, args []string) error { return x.Admin(args...) })
	runCtl   = withExecutor(func(x *ws.Executor, _ *ws.Projects, args []string) error { return x.Ctl(args...) })
	runConn  = withExecutor(func(x *ws.Executor, _ *ws.Projects, args []string) error {
		sub := ""
		if len(args) > 0 {
			sub, args = args[0], args[1:]
		}
		switch {
		case sub == "add":
			return x.AddConnectionManual(args)
		case sub == "list" && len(args) == 0:
			return x.CtlRead("connection", "list")
		case sub == "show" && len(args) == 1:
			return x.CtlRead("connection", "show", "--alias", args[0])
		case (sub == "enable" || sub == "disable") && len(args) == 1:
			return x.ChangeConnection(sub, args[0])
		case (sub == "rm" || sub == "remove") && len(args) == 1:
			return x.ChangeConnection("remove", args[0])
		}
		return fmt.Errorf("usage: ws %s", strings.ReplaceAll(connUsage, "\n", "\n       ws "))
	})
	runCheck = withExecutor(func(x *ws.Executor, ps *ws.Projects, args []string) error {
		if len(args) > 1 {
			return errors.New("usage: ws check [PROJECT]")
		}
		sel := ""
		if len(args) == 1 {
			sel = args[0]
		}
		p, err := ps.ProjectByArg(sel)
		if err != nil {
			return err
		}
		x.Project = p
		return x.CheckWorkspace()
	})
	runGrant  = withExecutor(grantFn("grant"))
	runRevoke = withExecutor(grantFn("revoke"))
)

// grantFn: «grant [PROJECT] ALIAS OPS». Without PROJECT: the only project.
func grantFn(kind string) func(*ws.Executor, *ws.Projects, []string) error {
	return func(x *ws.Executor, ps *ws.Projects, args []string) error {
		if len(args) != 2 && len(args) != 3 {
			return fmt.Errorf("usage: ws %s [PROJECT] ALIAS OPS   (e.g. ws %s my-db test,schemas,tables,columns,query)", kind, kind)
		}
		sel := ""
		if len(args) == 3 {
			sel, args = args[0], args[1:]
		}
		p, err := ps.ProjectByArg(sel)
		if err != nil {
			return err
		}
		x.Project = p
		return x.ChangeGrant(kind, args[0], strings.Split(args[1], ","))
	}
}
