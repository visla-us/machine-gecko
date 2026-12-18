//go:build !darwin

package check

// applySignature is a no-op outside macOS.
func applySignature(ev map[string]any, path string) {}
