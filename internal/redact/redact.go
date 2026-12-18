// Package redact removes secrets from collected strings before they reach the
// agent's model. Over-redaction is preferred to leaking; redaction only covers
// the formats listed here and is not a guarantee.
package redact

import (
	"regexp"
	"strings"
)

// MaxRunes bounds every collected string so output stays small enough for an
// agent context window.
const MaxRunes = 400

var patterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	// PEM private key blocks.
	{
		regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		"-----BEGIN PRIVATE KEY----- *** -----END PRIVATE KEY-----",
	},
	// Common token formats.
	{
		regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{16,})\b`),
		"***",
	},
	// JWTs.
	{
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}`),
		"***",
	},
	// Authorization headers in captured output.
	{
		regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`),
		"Bearer ***",
	},
	{
		regexp.MustCompile(`(?i)\b(basic)\s+[A-Za-z0-9+/=]{8,}`),
		"Basic ***",
	},
	// Credentials embedded in URLs.
	{
		regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@`),
		"${1}***@",
	},
	// URL query parameters that carry credentials.
	{
		regexp.MustCompile(`(?i)([?&](?:token|key|api_key|apikey|access_token|secret|password|sig|signature)=)([^&\s]+)`),
		"${1}***",
	},
	// KEY=value assignments where the key names a credential.
	{
		regexp.MustCompile(`(?i)\b([A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|COOKIE|SESSION)[A-Za-z0-9_]*)\s*=\s*("[^"]*"|'[^']*'|[^\s'"]+)`),
		"${1}=***",
	},
	// Flags such as --token value, --password=value.
	{
		regexp.MustCompile(`(?i)(--?(?:password|passwd|token|secret|api[-_]?key|access[-_]?key|auth|bearer|cookie|session)(?:=|\s+))(?:"[^"]*"|'[^']*'|[^\s'"]+)`),
		"${1}***",
	},
}

// String redacts secrets from s.
func String(s string) string {
	for _, p := range patterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// Truncate cuts s to at most max runes, appending an ellipsis when it was cut.
func Truncate(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// Clean redacts and truncates s for output.
func Clean(s string) string {
	return Truncate(String(s), MaxRunes)
}

// Evidence returns a redacted copy of a finding evidence map. Strings and
// string slices are cleaned; other scalars are kept as-is.
func Evidence(ev map[string]any) map[string]any {
	if ev == nil {
		return nil
	}
	out := make(map[string]any, len(ev))
	for k, v := range ev {
		out[k] = cleanValue(v)
	}
	return out
}

func cleanValue(v any) any {
	switch t := v.(type) {
	case string:
		return Clean(t)
	case []string:
		out := make([]string, 0, len(t))
		for _, s := range t {
			out = append(out, Clean(s))
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, x := range t {
			out = append(out, cleanValue(x))
		}
		return out
	case map[string]any:
		return Evidence(t)
	default:
		return v
	}
}

// JoinArgs joins argv into a single command line. Callers clean the result.
func JoinArgs(args []string) string {
	return strings.Join(args, " ")
}
