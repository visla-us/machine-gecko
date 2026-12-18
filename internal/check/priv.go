package check

import (
	"errors"
	"os"
	"time"

	"gecko/internal/execx"
)

var errNoPriv = errors.New("no privilege")

// runPriv runs a command directly when already root, or through `sudo -n`
// when --sudo was requested and credentials are cached.
func (r *runner) runPriv(timeout time.Duration, name string, args ...string) (string, string, error) {
	if r.isRoot {
		return execx.Run(timeout, name, args...)
	}
	if !r.priv {
		return "", "", errNoPriv
	}
	sudoArgs := append([]string{"-n", name}, args...)
	return execx.Run(timeout, "sudo", sudoArgs...)
}

// readFilePriv reads a file directly, falling back to `sudo cat` when it is
// only readable with elevation. ok=false with a non-empty note means the file
// could not be read and the reason should be surfaced to the user.
func (r *runner) readFilePriv(path string, limit int) (data []byte, ok bool, note string) {
	b, err := os.ReadFile(path)
	if err == nil {
		if limit > 0 && len(b) > limit {
			b = b[:limit]
		}
		return b, true, ""
	}
	if !os.IsPermission(err) {
		return nil, false, ""
	}
	if !r.priv {
		return nil, false, "需要 sudo 权限读取 " + path + "（请在终端运行 sudo \"$(command -v gecko)\" check --json 获取提权后的结果）"
	}
	out, errOut, runErr := r.runPriv(3*time.Second, "cat", path)
	if runErr != nil {
		msg := firstLine(errOut)
		if msg == "" {
			msg = firstLine(runErr.Error())
		}
		return nil, false, "sudo 读取 " + path + " 失败: " + msg
	}
	b = []byte(out)
	if limit > 0 && len(b) > limit {
		b = b[:limit]
	}
	return b, true, ""
}

// appendNote appends a semicolon-separated note when non-empty.
func appendNote(dst *string, note string) {
	if note == "" {
		return
	}
	if *dst == "" {
		*dst = note
		return
	}
	*dst += "; " + note
}
