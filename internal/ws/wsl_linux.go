package ws

import (
	"bufio"
	"os"
	"strings"
	"syscall"
)

// DetectWSL returns what the doctor needs to know when ws runs inside WSL, or nil elsewhere.
func DetectWSL() *WSLHost {
	if !inWSL() {
		return nil
	}
	w := &WSLHost{Drive: "C:"}
	mnt := driveMount("/proc/mounts")
	if mnt == "" {
		return w
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(mnt, &st); err == nil && st.Blocks > 0 {
		w.WindowsFree, w.Known = st.Bavail*uint64(st.Bsize), true
	}
	return w
}

func inWSL() bool {
	if os.Getenv("WSL_DISTRO_NAME") != "" {
		return true
	}
	if _, err := os.Stat("/proc/sys/fs/binfmt_misc/WSLInterop"); err == nil {
		return true
	}
	v, err := os.ReadFile("/proc/sys/kernel/osrelease")
	return err == nil && strings.Contains(strings.ToLower(string(v)), "microsoft")
}

// driveMount is where WSL mounted the Windows drive C: (/mnt/c unless /etc/wsl.conf moves it), read from the mount
// table so that a plain /mnt/c directory on WSL's own disk is not taken for it. Empty when it is not mounted.
func driveMount(mounts string) string {
	f, err := os.Open(mounts)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 3 {
			continue
		}
		if p := fs[1]; (p == "/mnt/c" || p == "/c") && (fs[2] == "9p" || fs[2] == "drvfs" || strings.HasPrefix(fs[0], "C:")) {
			return p
		}
	}
	return ""
}
