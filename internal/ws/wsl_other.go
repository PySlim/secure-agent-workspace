//go:build !linux

package ws

// DetectWSL: WSL is Linux, so there is nothing to detect elsewhere.
func DetectWSL() *WSLHost { return nil }
