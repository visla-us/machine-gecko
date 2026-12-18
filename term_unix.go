//go:build darwin || linux

package main

import (
	"io"
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

const (
	defaultRuleWidth = 100
	minRuleWidth     = 80
	maxRuleWidth     = 140
)

type winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

// ruleWidth returns an adaptive horizontal divider width based on the active
// terminal width (clamped between minRuleWidth and maxRuleWidth), falling back
// to COLUMNS or defaultRuleWidth on non-TTY outputs.
func ruleWidth(w io.Writer) int {
	cols := 0
	if f, ok := w.(*os.File); ok {
		var ws winsize
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			f.Fd(),
			uintptr(syscall.TIOCGWINSZ),
			uintptr(unsafe.Pointer(&ws)),
		)
		if errno == 0 && ws.Col > 0 {
			cols = int(ws.Col)
		}
	}
	if cols == 0 {
		if v := os.Getenv("COLUMNS"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cols = n
			}
		}
	}
	if cols == 0 {
		return defaultRuleWidth
	}
	if cols < minRuleWidth {
		return minRuleWidth
	}
	if cols > maxRuleWidth {
		return maxRuleWidth
	}
	return cols
}
