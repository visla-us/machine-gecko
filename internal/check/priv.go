package check

import (
	"errors"
	"os"
)

var errNoPriv = errors.New("no privilege")

// runPriv runs a command directly when already root, or through `sudo -n`
// when --sudo was requested and credentials are cached. `sudo -n` never
// prompts, so no command gecko runs can wait for a password.
func (r *runner) runPriv(name string, args ...string) (string, string, error) {
	if r.isRoot {
		return runCmd(name, args...)
	}
	if !r.priv {
		return "", "", errNoPriv
	}
	sudoArgs := append([]string{"-n", name}, args...)
	return runCmd("sudo", sudoArgs...)
}

// readFilePriv reads a file directly, falling back to `sudo cat` when it is
// only readable with elevation. ok=false with a non-empty note means the file
// could not be read and the reason must be surfaced as a coverage gap.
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
		return nil, false, "需要 root 权限读取 " + path
	}
	out, errOut, runErr := r.runPriv("cat", path)
	if runErr != nil {
		return nil, false, "读取 " + path + " 失败: " + cmdFailure(runErr, errOut)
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
