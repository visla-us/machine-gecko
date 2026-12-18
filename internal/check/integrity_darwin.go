//go:build darwin

package check

import "gecko/internal/model"

// integrityPlatformFindings has no macOS-only file checks yet; launchd
// environment injection is covered in the persistence check.
func integrityPlatformFindings(r *runner, res *checkRun) []model.Finding { return nil }
