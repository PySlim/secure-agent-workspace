//go:build unix

package connections

import (
	"os"
	"syscall"
)

const oNoFollow = syscall.O_NOFOLLOW

// fileOwner devuelve el uid del dueño del archivo.
func fileOwner(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
