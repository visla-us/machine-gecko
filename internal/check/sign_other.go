//go:build !darwin

package check

import "gecko/internal/model"

// applySignature is a no-op outside macOS.
func applySignature(ev map[string]any, path string) {}

// enrichProcessSignatures is a no-op outside macOS.
func enrichProcessSignatures(items []model.ProcessSummary) {}
