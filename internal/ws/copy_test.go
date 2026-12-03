package ws

import "testing"

func TestWorkspacePath(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", "/workspace"},
		{"my_repo", "/workspace/my_repo"},
		{"repo/sub/", "/workspace/repo/sub"},
		{"/workspace", "/workspace"},
		{"/workspace/repo/../other/x.zip", "/workspace/other/x.zip"},
	} {
		if got, err := WorkspacePath(tc.in); err != nil || got != tc.want {
			t.Errorf("WorkspacePath(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"../etc", "/home/claude/.bashrc", "/workspacex/y", "/workspace/../etc/passwd", "/"} {
		if got, err := WorkspacePath(in); err == nil {
			t.Errorf("WorkspacePath(%q) = %q, want an error", in, got)
		}
	}
}

func TestCopyInOut(t *testing.T) {
	cfg, err := configFrom("/cfg", map[string]string{"WS_EXECUTOR": "container"})
	if err != nil {
		t.Fatal(err)
	}
	p := &Project{Name: "demo", UID: 1002}
	rt := fakeRuntime{
		"container inspect --format {{.State.Status}} claude-ws-demo": "running\n",
		"cp /tmp/a.zip claude-ws-demo:/workspace/repo":                "",
		"cp claude-ws-demo:/workspace/repo/report.md .":               "",
	}
	x := &Executor{Cfg: cfg, RT: rt, Project: p}
	if err := x.CopyIn("/tmp/a.zip", "/workspace/repo"); err != nil {
		t.Errorf("CopyIn: %v", err)
	}
	if err := x.CopyOut("/workspace/repo/report.md", "."); err != nil {
		t.Errorf("CopyOut: %v", err)
	}
	x.RT = fakeRuntime{} // no container
	if err := x.CopyIn("/tmp/a.zip", "/workspace"); err == nil {
		t.Error("CopyIn into a missing workspace should fail")
	}
}
