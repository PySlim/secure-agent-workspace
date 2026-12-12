package ws

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

const goodInfo = `{"host":{"networkBackend":"netavark","networkBackendInfo":{"dns":{"path":"/usr/libexec/podman/aardvark-dns"}},"security":{"rootless":true},"ociRuntime":{"name":"crun"},"cgroupVersion":"v2",
 "idMappings":{"uidmap":[{"container_id":0,"host_id":1000,"size":1},{"container_id":1,"host_id":100000,"size":65536}],
               "gidmap":[{"container_id":0,"host_id":1000,"size":1},{"container_id":1,"host_id":100000,"size":65536}]}},
 "store":{"graphRoot":"/home/u/.local/share/containers/storage","graphRootAllocated":100000000000,"graphRootUsed":40000000000},
 "version":{"Version":"5.3.1"}}`

func lookAll(string) (string, error) { return "/usr/bin/x", nil }

func levels(cs []Check) map[string]Level {
	m := map[string]Level{}
	for _, c := range cs {
		m[c.Name] = c.Level
	}
	return m
}

func TestDoctorLinuxReady(t *testing.T) {
	h := Host{GOOS: "linux", LookPath: lookAll, RT: fakeRuntime{"info --format json": goodInfo}, ConfigPath: filepath.Join(t.TempDir(), "config")}
	cs := Doctor(h)
	for _, c := range cs {
		if c.Level == Fail {
			t.Errorf("unexpected FAIL: %+v", c)
		}
	}
	if l := levels(cs); l["config"] != Warn || l["subuid/subgid"] != OK || l["disk"] != OK {
		t.Errorf("%v", l)
	}
	var b bytes.Buffer
	if RenderDoctor(&b, cs) || !strings.Contains(b.String(), "Ready.") || !strings.Contains(b.String(), "ws init") {
		t.Errorf("%s", b.String())
	}
}

func TestDoctorLinuxProblems(t *testing.T) {
	bad := strings.NewReplacer(`"rootless":true`, `"rootless":false`, `"size":65536`, `"size":1000`,
		`"cgroupVersion":"v2"`, `"cgroupVersion":"v1"`, `"graphRootUsed":40000000000`, `"graphRootUsed":99000000000`, `"crun"`, `"runc"`).Replace(goodInfo)
	look := func(b string) (string, error) {
		if b == "gh" {
			return "", errors.New("no")
		}
		return "/usr/bin/" + b, nil
	}
	cs := Doctor(Host{GOOS: "linux", LookPath: look, RT: fakeRuntime{"info --format json": bad}})
	l := levels(cs)
	want := map[string]Level{"rootless": Fail, "subuid/subgid": Fail, "cgroups": Warn, "disk": Warn, "oci runtime": Warn, "gh": Warn, "git": OK}
	for k, v := range want {
		if l[k] != v {
			t.Errorf("%s = %v, want %v", k, l[k], v)
		}
	}
	var b bytes.Buffer
	if !RenderDoctor(&b, cs) || !strings.Contains(b.String(), "usermod --add-subuids") {
		t.Errorf("%s", b.String())
	}
}

func TestDoctorNoPodman(t *testing.T) {
	cs := Doctor(Host{GOOS: "windows", LookPath: func(string) (string, error) { return "", errors.New("no") }, RT: fakeRuntime{}})
	if cs[0].Name != "podman" || cs[0].Level != Fail || !strings.Contains(cs[0].Fix, "winget") {
		t.Fatalf("%+v", cs[0])
	}
}

func TestDoctorMachine(t *testing.T) {
	for _, c := range []struct {
		inspect string
		level   Level
		fix     string
	}{
		{`[]`, Fail, "podman machine init"},
		{`[{"Name":"podman-machine-default","State":"stopped"}]`, Fail, "podman machine start podman-machine-default"},
		{`[{"Name":"podman-machine-default","State":"running"}]`, OK, ""},
	} {
		rt := fakeRuntime{"machine inspect": c.inspect, "info --format json": goodInfo}
		cs := Doctor(Host{GOOS: "darwin", LookPath: lookAll, RT: rt})
		if cs[0].Name != "podman machine" || cs[0].Level != c.level || !strings.Contains(cs[0].Fix, c.fix) {
			t.Errorf("%s: %+v", c.inspect, cs[0])
		}
		if c.level == OK && levels(cs)["rootless"] != OK {
			t.Errorf("checks after a running machine were skipped: %+v", cs)
		}
	}
}

func TestDoctorNoArchitectureWarning(t *testing.T) {
	// The images are published for amd64 and arm64: neither runs emulated.
	for _, arch := range []string{"amd64", "arm64"} {
		h := Host{GOOS: "linux", GOARCH: arch, LookPath: lookAll, RT: fakeRuntime{"info --format json": goodInfo}}
		if _, ok := levels(Doctor(h))["architecture"]; ok {
			t.Errorf("no architecture line on %s", arch)
		}
	}
}

func TestDoctorOldPodmanFails(t *testing.T) {
	for v, want := range map[string]Level{"3.4.4": Fail, "4.9.3": OK, "5.3.1": OK, "6.2.0": OK} {
		c := versionCheck(v)
		if c.Level != want {
			t.Errorf("podman %s: level %v, want %v", v, c.Level, want)
		}
		if want == Fail && !strings.Contains(c.Fix, "24.04") {
			t.Errorf("podman %s: the fix names Ubuntu 24.04: %q", v, c.Fix)
		}
	}
}

func TestToolHint(t *testing.T) {
	for _, c := range []struct{ goos, bin, want string }{
		{"linux", "gh", "sudo apt install gh, sudo dnf install gh, sudo pacman -S github-cli"},
		{"linux", "git", "sudo pacman -S git)"},
		{"darwin", "gh", "brew install gh"},
		{"windows", "gh", "winget install GitHub.cli"},
		{"windows", "git", "winget install Git.Git"},
	} {
		if got := (Host{GOOS: c.goos}).toolHint(c.bin); !strings.Contains(got, c.want) {
			t.Errorf("%s %s: %q, want it to contain %q", c.goos, c.bin, got, c.want)
		}
	}
}

func TestDoctorCgroupControllers(t *testing.T) {
	withCtl := func(manager, ctl string) string {
		return strings.Replace(goodInfo, `"cgroupVersion":"v2",`,
			`"cgroupVersion":"v2","cgroupManager":"`+manager+`","cgroupControllers":`+ctl+`,`, 1)
	}
	running := `[{"Name":"podman-machine-default","State":"running"}]`
	for _, c := range []struct {
		name, goos, info string
		level            Level
		fix              string
	}{
		{"systemd delegation", "linux", withCtl("systemd", `["cpu","memory","pids"]`), OK, ""},
		{"not reported", "linux", goodInfo, OK, ""},
		{"no delegation on linux", "linux", withCtl("cgroupfs", `["cpu"]`), Fail, "rootlesscontaine.rs"},
		// a rootless podman machine on WSL created by Podman 5.8: cgroupfs and no controllers at all
		{"old podman machine on WSL", "windows", withCtl("cgroupfs", `[]`), Fail, "Podman 6.2 or later, then recreate the machine"},
		// one created by Podman 6.2.1: WSL's systemd delegates the controllers
		{"podman machine on WSL, Podman 6.2", "windows", withCtl("systemd", `["cpu","io","memory","pids"]`), OK, ""},
	} {
		rt := fakeRuntime{"info --format json": c.info, "machine inspect": running}
		var got *Check
		for _, ch := range Doctor(Host{GOOS: c.goos, LookPath: lookAll, RT: rt}) {
			if ch.Name == "cgroups" {
				ch := ch
				got = &ch
			}
		}
		if got == nil {
			t.Fatalf("%s: no cgroups line", c.name)
		}
		if got.Level != c.level || !strings.Contains(got.Fix, c.fix) {
			t.Errorf("%s: %+v", c.name, *got)
		}
		if c.level == Fail && (!strings.Contains(got.Detail, "memory") || !strings.Contains(got.Detail, "cgroupfs")) {
			t.Errorf("%s: the detail names what is missing and the manager: %q", c.name, got.Detail)
		}
	}
}

func TestDoctorNetworkBackend(t *testing.T) {
	tests := []struct {
		name  string
		info  string
		level Level
	}{
		{"netavark with aardvark-dns", goodInfo, OK},
		{"cni backend", strings.Replace(goodInfo, `"networkBackend":"netavark"`, `"networkBackend":"cni"`, 1), Warn},
		{"empty backend", strings.Replace(goodInfo, `"networkBackend":"netavark"`, `"networkBackend":""`, 1), Warn},
		{"netavark without aardvark-dns", strings.Replace(goodInfo, `,"networkBackendInfo":{"dns":{"path":"/usr/libexec/podman/aardvark-dns"}}`, "", 1), Warn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs := Doctor(Host{GOOS: "linux", LookPath: lookAll, RT: fakeRuntime{"info --format json": tt.info}})
			var got *Check
			for i := range cs {
				if cs[i].Name == "network backend" {
					got = &cs[i]
				}
			}
			if got == nil {
				t.Fatal("no network backend check")
			}
			if got.Level != tt.level {
				t.Errorf("level %v, want %v (%s)", got.Level, tt.level, got.Detail)
			}
			if tt.level == OK && got.Fix != "" {
				t.Errorf("OK check has a fix: %q", got.Fix)
			}
			if tt.level != OK && got.Fix == "" {
				t.Errorf("%v check has no fix", got.Level)
			}
		})
	}
}

func TestDiskCheckWSL(t *testing.T) {
	var info podmanInfo
	info.Store.GraphRoot = "/home/u/.local/share/containers/storage"
	info.Store.GraphRootAllocated, info.Store.GraphRootUsed = 1007<<30, 2<<30 // WSL's virtual disk: about 1 TiB
	for name, tc := range map[string]struct {
		wsl        *WSLHost
		level      Level
		inDetail   string
		fixMention string
	}{
		"not WSL":        {nil, OK, "1005.0 GiB free in /home/u", ""},
		"C: has room":    {&WSLHost{Drive: "C:", WindowsFree: 60 << 30, Known: true}, OK, "60.0 GiB free on C:, which holds WSL's disk (WSL's virtual disk: 1005.0 GiB free)", ""},
		"C: almost full": {&WSLHost{Drive: "C:", WindowsFree: 3 << 30, Known: true}, Warn, "3.0 GiB free on C:", "on C: (in Windows)"},
		"C: not mounted": {&WSLHost{Drive: "C:"}, OK, "the real limit is the free space on the Windows drive that holds it (usually C:)", ""},
	} {
		c := diskCheck(Host{GOOS: "linux", WSL: tc.wsl}, info)
		if c.Level != tc.level || !strings.Contains(c.Detail, tc.inDetail) || !strings.Contains(c.Fix, tc.fixMention) {
			t.Errorf("%s: %+v", name, c)
		}
	}
	// WSL's own disk can be the short one too (a size limit set in .wslconfig).
	info.Store.GraphRootUsed = 1000 << 30
	c := diskCheck(Host{GOOS: "linux", WSL: &WSLHost{Drive: "C:", WindowsFree: 60 << 30, Known: true}}, info)
	if c.Level != Warn || !strings.Contains(c.Fix, "podman system prune") {
		t.Errorf("small WSL disk: %+v", c)
	}
}
