package ws

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Level is the outcome of one doctor check.
type Level int

const (
	OK   Level = iota
	Warn       // works, but something is missing or not recommended
	Fail       // ws will not work until it is fixed
)

// Check is one line of «ws doctor».
type Check struct {
	Name   string
	Level  Level
	Detail string
	Fix    string // what to run or change; empty when Level is OK
}

// Host is what the doctor needs from the machine; tests use a fake.
type Host struct {
	GOOS     string
	GOARCH   string
	LookPath func(string) (string, error)
	RT       Runtime // podman
	// ConfigPath is the launcher configuration (may not exist yet).
	ConfigPath string
	// WSL is set when ws runs inside WSL (DetectWSL); nil elsewhere.
	WSL *WSLHost
}

// WSLHost is what the doctor knows about the Windows side when ws runs inside WSL. WSL's disk is a virtual disk
// (.vhdx) that grows on demand, so its free space is a virtual size: the real limit is the free space on the Windows
// drive that holds it (C: unless the distribution was moved).
type WSLHost struct {
	Drive       string // "C:"
	WindowsFree uint64 // free bytes on Drive, when Known
	Known       bool
}

// SubIDRange is the size of the subordinate id range every container maps (--uidmap 0:1:65536).
const SubIDRange = 65536

// MinFreeBytes: below this, building the images is likely to fail.
const MinFreeBytes = 10 << 30

// MinPodmanMajor is the oldest podman major version ws works with: 3.x lacks options ws uses (--passwd-entry) and
// has another network stack (CNI).
const MinPodmanMajor = 4

// podmanInfo is the part of «podman info --format json» the doctor reads.
type podmanInfo struct {
	Host struct {
		Security struct {
			Rootless bool `json:"rootless"`
		} `json:"security"`
		OCIRuntime struct {
			Name string `json:"name"`
		} `json:"ociRuntime"`
		CgroupVersion string `json:"cgroupVersion"`
		CgroupManager string `json:"cgroupManager"`
		// CgroupControllers are the controllers podman may use; nil when podman does not report them.
		CgroupControllers  *[]string `json:"cgroupControllers"`
		NetworkBackend     string    `json:"networkBackend"`
		NetworkBackendInfo struct {
			DNS struct {
				Path    string `json:"path"`
				Version string `json:"version"`
			} `json:"dns"`
		} `json:"networkBackendInfo"`
		IDMappings struct {
			UIDMap []idMap `json:"uidmap"`
			GIDMap []idMap `json:"gidmap"`
		} `json:"idMappings"`
	} `json:"host"`
	Store struct {
		GraphRoot          string `json:"graphRoot"`
		GraphRootAllocated uint64 `json:"graphRootAllocated"`
		GraphRootUsed      uint64 `json:"graphRootUsed"`
	} `json:"store"`
	Version struct {
		Version string `json:"Version"`
	} `json:"version"`
}

type idMap struct {
	ContainerID int `json:"container_id"`
	HostID      int `json:"host_id"`
	Size        int `json:"size"`
}

// mappedIDs is how many ids the user namespace has beyond id 0 (the user itself).
func mappedIDs(m []idMap) int {
	n := 0
	for _, e := range m {
		if e.ContainerID > 0 {
			n += e.Size
		} else if e.Size > 1 {
			n += e.Size - 1
		}
	}
	return n
}

func (h Host) machine() bool { return h.GOOS == "darwin" || h.GOOS == "windows" }

// toolHint says how to install git or gh on this system.
func (h Host) toolHint(bin string) string {
	switch h.GOOS {
	case "darwin":
		return "brew install " + bin
	case "windows":
		if bin == "gh" {
			return "winget install GitHub.cli"
		}
		return "winget install Git.Git"
	}
	pacman := bin
	if bin == "gh" {
		pacman = "github-cli" // Arch names the package after the project
	}
	return "install " + bin + " with your distribution's package manager (e.g. sudo apt install " + bin +
		", sudo dnf install " + bin + ", sudo pacman -S " + pacman + ")"
}

func (h Host) installHint() string {
	switch h.GOOS {
	case "darwin":
		return "install Podman: brew install podman (or the installer from podman.io)"
	case "windows":
		return "install Podman: winget install RedHat.Podman (or the installer from podman.io)"
	}
	return "install podman with your distribution's package manager (e.g. sudo pacman -S podman, sudo apt install podman)"
}

// Doctor runs every check, in order; later checks are skipped when podman is not usable.
func Doctor(h Host) []Check {
	var cs []Check
	add := func(c Check) { cs = append(cs, c) }

	if _, err := h.LookPath("podman"); err != nil {
		add(Check{Name: "podman", Level: Fail, Detail: "not found in PATH", Fix: h.installHint()})
		return append(cs, toolChecks(h)...)
	}
	if h.machine() {
		c, ok := machineCheck(h)
		add(c)
		if !ok {
			return append(cs, toolChecks(h)...)
		}
	}
	out, err := h.RT.Output("info", "--format", "json")
	var info podmanInfo
	if err == nil {
		err = json.Unmarshal([]byte(out), &info)
	}
	if err != nil {
		add(Check{Name: "podman", Level: Fail, Detail: "«podman info» failed: " + err.Error(),
			Fix: "run «podman info» to see the error; on Linux, «podman system migrate» often fixes a stale setup"})
		return append(cs, toolChecks(h)...)
	}
	add(versionCheck(info.Version.Version))
	add(rootlessCheck(h, info))
	add(subIDCheck(h, info))
	add(networkBackendCheck(h, info))
	if info.Host.CgroupVersion != "" && info.Host.CgroupVersion != "v2" {
		add(Check{Name: "cgroups", Level: Warn, Detail: "cgroups " + info.Host.CgroupVersion + ": memory and process limits are not applied without root",
			Fix: "boot with cgroups v2 (systemd.unified_cgroup_hierarchy=1); most current distributions already do"})
	} else {
		add(cgroupCheck(h, info))
	}
	if rt := info.Host.OCIRuntime.Name; rt != "" && rt != "crun" {
		add(Check{Name: "oci runtime", Level: Warn, Detail: rt + " (ws is tested with crun)", Fix: "install crun; podman picks it by default"})
	} else if rt != "" {
		add(Check{Name: "oci runtime", Level: OK, Detail: rt})
	}
	add(diskCheck(h, info))
	if h.GOARCH == "arm64" {
		fix := "expect it to be slower; on Linux, install qemu-user-static (binfmt) so podman can run amd64 images"
		if h.machine() {
			fix = "expect it to be slower (the podman machine runs amd64 images through emulation)"
		}
		add(Check{Name: "architecture", Level: Warn, Detail: "arm64: the images are amd64 only and run emulated", Fix: fix})
	}
	cs = append(cs, toolChecks(h)...)
	add(configCheck(h))
	return cs
}

func machineCheck(h Host) (Check, bool) {
	out, err := h.RT.Output("machine", "inspect")
	var ms []struct {
		Name  string `json:"Name"`
		State string `json:"State"`
	}
	if err == nil {
		err = json.Unmarshal([]byte(out), &ms)
	}
	if err != nil || len(ms) == 0 {
		return Check{Name: "podman machine", Level: Fail, Detail: "no podman machine",
			Fix: "podman machine init && podman machine start"}, false
	}
	m := ms[0]
	if m.State != "running" {
		return Check{Name: "podman machine", Level: Fail, Detail: m.Name + " is " + m.State, Fix: "podman machine start " + m.Name}, false
	}
	return Check{Name: "podman machine", Level: OK, Detail: m.Name + " running"}, true
}

func versionCheck(v string) Check {
	major, _ := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	if major < MinPodmanMajor {
		return Check{Name: "podman", Level: Fail, Detail: "version " + v + fmt.Sprintf(" (ws needs %d.x or later)", MinPodmanMajor),
			Fix: "install a newer podman from your distribution (on Ubuntu: 24.04 or later; 22.04 ships 3.4)"}
	}
	return Check{Name: "podman", Level: OK, Detail: "version " + v}
}

func rootlessCheck(h Host, info podmanInfo) Check {
	if info.Host.Security.Rootless {
		return Check{Name: "rootless", Level: OK, Detail: "podman runs without root"}
	}
	fix := "run ws as your own user, not with sudo or as root"
	if h.machine() {
		fix = "podman machine stop && podman machine set --rootful=false && podman machine start"
	}
	return Check{Name: "rootless", Level: Fail, Detail: "podman runs as root", Fix: fix}
}

// limitControllers are the cgroup controllers every workspace needs: ws always sets --memory and --pids-limit.
var limitControllers = []string{"memory", "pids"}

// cgroupCheck fails when podman cannot apply the memory and process limits ws sets on every container: crun would
// refuse to start them («open memory.max … No such file or directory»). This is the case of a rootless podman
// machine on WSL created by Podman 6.1 or earlier (cgroupfs, no controllers); machines created by Podman 6.2 or later
// run under WSL's systemd, which delegates cpu, io, memory and pids (tested on Windows Server 2025 with Podman 6.2.1).
func cgroupCheck(h Host, info podmanInfo) Check {
	if info.Host.CgroupControllers == nil {
		return Check{Name: "cgroups", Level: OK, Detail: "v2"}
	}
	have := map[string]bool{}
	for _, c := range *info.Host.CgroupControllers {
		have[c] = true
	}
	var missing []string
	for _, c := range limitControllers {
		if !have[c] {
			missing = append(missing, c)
		}
	}
	if len(missing) == 0 {
		return Check{Name: "cgroups", Level: OK, Detail: "v2"}
	}
	detail := fmt.Sprintf("v2, but podman cannot use the %s controller(s) (cgroup manager %s): ws cannot limit the "+
		"workspaces' memory and processes, so it does not start them", strings.Join(missing, ", "), info.Host.CgroupManager)
	fix := "enable cgroup delegation for your user (a systemd user session delegates memory and pids; " +
		"see https://rootlesscontaine.rs/getting-started/common/cgroup2/), then «podman system migrate»"
	switch h.GOOS {
	case "windows":
		fix = "this podman machine was created by Podman 6.1 or earlier, which runs it without WSL's systemd and " +
			"delegates no cgroup controllers (updating Podman does not change an existing machine). Install Podman " +
			"6.2 or later, then recreate the machine (it deletes its containers and images; «ws init» fetches them " +
			"again): podman machine rm, podman machine init, podman machine start. Or run ws inside WSL2 " +
			"(wsl --install -d Ubuntu-24.04, then the Linux steps of the README)"
	case "darwin":
		fix = "recreate the podman machine (podman machine rm && podman machine init) and run «ws doctor» again"
	}
	return Check{Name: "cgroups", Level: Fail, Detail: detail, Fix: fix}
}

// networkBackendCheck warns when Podman cannot resolve container names by itself.
// ws reaches the proxy and executor by name on an internal network, which needs
// netavark with aardvark-dns. The DNS plugin ships with the backend, so a missing
// path in podman info means the names will not resolve.
func networkBackendCheck(h Host, info podmanInfo) Check {
	const name = "network backend"
	if info.Host.NetworkBackend != "netavark" {
		backend := info.Host.NetworkBackend
		if backend == "" {
			backend = "unknown"
		}
		return Check{Name: name, Level: Warn,
			Detail: backend + " backend (ws needs netavark for name lookup)",
			Fix:    `set network_backend = "netavark" under [network] in ~/.config/containers/containers.conf, then podman system reset (deletes all containers, images and volumes)`}
	}
	path := info.Host.NetworkBackendInfo.DNS.Path
	if path == "" {
		fix := "install aardvark-dns with your package manager (it usually ships with netavark), then restart Podman"
		if h.machine() {
			fix = "recreate the podman machine (podman machine rm && podman machine init): it ships aardvark-dns"
		}
		return Check{Name: name, Level: Warn,
			Detail: "netavark but no aardvark-dns (ws cannot resolve container names)",
			Fix:    fix}
	}
	return Check{Name: name, Level: OK, Detail: "netavark with aardvark-dns"}
}

func subIDCheck(h Host, info podmanInfo) Check {
	u, g := mappedIDs(info.Host.IDMappings.UIDMap), mappedIDs(info.Host.IDMappings.GIDMap)
	if u >= SubIDRange && g >= SubIDRange {
		return Check{Name: "subuid/subgid", Level: OK, Detail: fmt.Sprintf("%d uids, %d gids", u, g)}
	}
	fix := fmt.Sprintf("sudo usermod --add-subuids 100000-%d --add-subgids 100000-%d \"$USER\" && podman system migrate",
		100000+SubIDRange-1, 100000+SubIDRange-1)
	if h.machine() {
		fix = "recreate the podman machine (podman machine rm && podman machine init): its user has a default range"
	}
	return Check{Name: "subuid/subgid", Level: Fail,
		Detail: fmt.Sprintf("%d uids and %d gids mapped; ws needs %d of each (/etc/subuid, /etc/subgid)", u, g, SubIDRange), Fix: fix}
}

func diskCheck(h Host, info podmanInfo) Check {
	s := info.Store
	fix := fmt.Sprintf("free at least %d GiB (podman system prune removes unused images)", MinFreeBytes>>30)
	known := s.GraphRootAllocated > 0 && s.GraphRootUsed <= s.GraphRootAllocated
	var free uint64
	d := "free space unknown (" + s.GraphRoot + ")"
	if known {
		free = s.GraphRootAllocated - s.GraphRootUsed
		d = fmt.Sprintf("%.1f GiB free in %s", gib(free), s.GraphRoot)
	}
	if w := h.WSL; w != nil {
		// Inside WSL that figure is the virtual size of WSL's disk; what counts is the Windows drive that holds it.
		if !w.Known {
			d += "; inside WSL this is WSL's virtual disk: the real limit is the free space on the Windows drive that holds it (usually " + w.Drive + ")"
			if known && free < MinFreeBytes {
				return Check{Name: "disk", Level: Warn, Detail: d, Fix: fix}
			}
			return Check{Name: "disk", Level: OK, Detail: d}
		}
		d = fmt.Sprintf("%.1f GiB free on %s, which holds WSL's disk", gib(w.WindowsFree), w.Drive)
		if known {
			d += fmt.Sprintf(" (WSL's virtual disk: %.1f GiB free)", gib(free))
		}
		switch {
		case w.WindowsFree < MinFreeBytes:
			return Check{Name: "disk", Level: Warn, Detail: d, Fix: fmt.Sprintf("free at least %d GiB on %s (in Windows), "+
				"or podman system prune inside WSL (WSL's disk does not give space back to Windows by itself)", MinFreeBytes>>30, w.Drive)}
		case known && free < MinFreeBytes:
			return Check{Name: "disk", Level: Warn, Detail: d, Fix: fix}
		}
		return Check{Name: "disk", Level: OK, Detail: d}
	}
	if known && free < MinFreeBytes {
		return Check{Name: "disk", Level: Warn, Detail: d, Fix: fix}
	}
	return Check{Name: "disk", Level: OK, Detail: d}
}

func gib(b uint64) float64 { return float64(b) / (1 << 30) }

func toolChecks(h Host) []Check {
	var cs []Check
	for _, t := range []struct{ bin, why string }{
		{"git", "ws manifest init"},
		{"gh", "ws project add reads the project manifest from GitHub"},
	} {
		if p, err := h.LookPath(t.bin); err == nil {
			cs = append(cs, Check{Name: t.bin, Level: OK, Detail: p})
		} else {
			cs = append(cs, Check{Name: t.bin, Level: Warn, Detail: "not found (optional: " + t.why + ")", Fix: h.toolHint(t.bin)})
		}
	}
	return cs
}

func configCheck(h Host) Check {
	if h.ConfigPath == "" {
		return Check{Name: "config", Level: Warn, Detail: "no configuration path", Fix: "ws init"}
	}
	cfg, err := LoadConfig(h.ConfigPath)
	switch {
	case errors.Is(err, ErrNoConfig):
		return Check{Name: "config", Level: Warn, Detail: "not configured yet (" + h.ConfigPath + ")", Fix: "ws init"}
	case err != nil:
		return Check{Name: "config", Level: Fail, Detail: err.Error(), Fix: "fix " + h.ConfigPath + " or run ws init again"}
	}
	return Check{Name: "config", Level: OK, Detail: cfg.Name + " (" + h.ConfigPath + ")"}
}

// RenderDoctor prints the checks and reports whether any failed.
func RenderDoctor(w io.Writer, cs []Check) (failed bool) {
	marks := map[Level]string{OK: "ok  ", Warn: "warn", Fail: "FAIL"}
	for _, c := range cs {
		fmt.Fprintf(w, "%s  %-15s %s\n", marks[c.Level], c.Name, c.Detail)
		if c.Fix != "" {
			fmt.Fprintf(w, "      %-15s → %s\n", "", c.Fix)
		}
		failed = failed || c.Level == Fail
	}
	if failed {
		fmt.Fprintln(w, "\nws will not work until the FAIL lines are fixed.")
	} else {
		fmt.Fprintln(w, "\nReady.")
	}
	return failed
}
