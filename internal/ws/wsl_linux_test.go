package ws

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDriveMount(t *testing.T) {
	for name, tc := range map[string]struct{ mounts, want string }{
		"wsl2 9p": {"/dev/sdc / ext4 rw 0 0\nC:\\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\\;uid=1000 0 0\n", "/mnt/c"},
		"drvfs":   {"C: /mnt/c drvfs rw 0 0\n", "/mnt/c"},
		"root=/":  {"C:\\134 /c 9p rw,aname=drvfs 0 0\n", "/c"},
		"none":    {"/dev/sdc / ext4 rw 0 0\n", ""},
		"other":   {"D:\\134 /mnt/d 9p rw 0 0\n/dev/sdb /mnt/c ext4 rw 0 0\n", ""}, // a plain /mnt/c is not the C: drive
	} {
		p := filepath.Join(t.TempDir(), "mounts")
		os.WriteFile(p, []byte(tc.mounts), 0o644)
		if got := driveMount(p); got != tc.want {
			t.Errorf("%s: driveMount = %q, want %q", name, got, tc.want)
		}
	}
	if got := driveMount(filepath.Join(t.TempDir(), "missing")); got != "" {
		t.Errorf("missing file: %q", got)
	}
}
