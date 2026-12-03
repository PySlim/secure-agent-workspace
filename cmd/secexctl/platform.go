package main

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
)

type Platform struct {
	ID        string // manjaro | arch | ubuntu
	VersionID string
	Arch      string // amd64 | arm64
	Supported bool
	Note      string
}

func (p Platform) String() string { return fmt.Sprintf("%s %s (%s)", p.ID, p.VersionID, p.Arch) }

func parseOSRelease(b []byte) map[string]string {
	m := map[string]string{}
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if ok {
			m[k] = strings.Trim(v, `"'`)
		}
	}
	return m
}

// detectPlatform admite Manjaro/Arch (rolling) y Ubuntu 24.04 LTS, en amd64 y arm64.
func (e *Env) detectPlatform() (Platform, error) {
	b, err := os.ReadFile(e.P("/etc/os-release"))
	if err != nil {
		b, err = os.ReadFile(e.P("/usr/lib/os-release"))
	}
	if err != nil {
		return Platform{}, errors.New("could not read /etc/os-release: unknown platform")
	}
	m := parseOSRelease(b)
	p := Platform{ID: strings.ToLower(m["ID"]), VersionID: m["VERSION_ID"], Arch: runtime.GOARCH}
	if e.Platform != "" { // solo ensayos
		p.ID = e.Platform
	}
	like := " " + strings.ToLower(m["ID_LIKE"]) + " "
	switch {
	case p.ID == "manjaro" || p.ID == "arch" || strings.Contains(like, " arch "):
		p.Supported, p.Note = true, "Manjaro/Arch (rolling)"
	case p.ID == "ubuntu" && p.VersionID == "24.04":
		p.Supported, p.Note = true, "Ubuntu 24.04 LTS"
	case p.ID == "ubuntu":
		p.Note = "only Ubuntu 24.04 LTS is supported"
	default:
		p.Note = "unsupported distribution (Manjaro/Arch or Ubuntu 24.04)"
	}
	if p.Arch != "amd64" && p.Arch != "arm64" {
		p.Supported, p.Note = false, "unsupported architecture: "+p.Arch
	}
	return p, nil
}

// systemdVersion obtiene la versión mayor de systemd (≥ 250 por LoadCredential y %d).
func (e *Env) systemdVersion() (int, error) {
	out, err := e.Run("systemctl", "--version")
	if err != nil {
		return 0, fmt.Errorf("systemctl not available: %w", err)
	}
	f := strings.Fields(strings.SplitN(out, "\n", 2)[0])
	if len(f) < 2 || f[0] != "systemd" {
		return 0, errors.New("could not parse «systemctl --version»")
	}
	v, err := strconv.Atoi(f[1])
	if err != nil {
		return 0, err
	}
	return v, nil
}

const minSystemd = 250

// checkBinary verifica que sea un ELF ejecutable de la arquitectura del equipo.
func checkBinary(path, arch string) error {
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("%s: not a valid ELF (%v)", path, err)
	}
	defer f.Close()
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[arch]
	if f.Machine != want {
		return fmt.Errorf("%s: architecture %v differs from this machine's (%s)", path, f.Machine, arch)
	}
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return fmt.Errorf("%s: not executable", path)
	}
	return nil
}
