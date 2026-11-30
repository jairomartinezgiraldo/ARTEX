package agent

import (
	"encoding/json"
	"strings"
)

// firstURLToken extracts and normalizes the first http(s) URL found in s, for
// deterministic intent dedup. Returns "" when no URL is present. Normalization:
// lowercased, scheme dropped, trailing slash and trailing punctuation removed, so
// "https://Example.com/" and "http://example.com" compare equal. Strings-only (no
// regexp/net-url imports) to keep the change self-contained.
func firstURLToken(s string) string {
	low := strings.ToLower(s)
	idx := strings.Index(low, "https://")
	if idx < 0 {
		idx = strings.Index(low, "http://")
	}
	if idx < 0 {
		return ""
	}
	rest := low[idx:]
	// cut at the first character that cannot be part of a URL token
	end := strings.IndexAny(rest, " \t\n\r\"'`<>()[]{},;")
	if end >= 0 {
		rest = rest[:end]
	}
	// drop the scheme so http:// and https:// of the same host compare equal
	rest = strings.TrimPrefix(rest, "https://")
	rest = strings.TrimPrefix(rest, "http://")
	// trim trailing punctuation and slashes
	rest = strings.TrimRight(rest, "/.,;:")
	return rest
}

// findActiveIntentSameURL returns the id of an existing open/running intent that
// targets the same URL as summary, or 0 when there is none (or summary has no URL).
// This is the deterministic guard against the small planner reemitting the same
// recon direction with different wording: same URL -> same probe -> redundant.
func (t *ToolSet) findActiveIntentSameURL(summary string) int64 {
	target := firstURLToken(summary)
	if target == "" || t.ts == nil {
		return 0
	}
	active, err := t.ts.ActiveIntents(300)
	if err != nil {
		return 0 // best-effort: on error, don't block intent creation
	}
	for _, n := range active {
		var p struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if firstURLToken(p.Summary) == target {
			return n.ID
		}
	}
	return 0
}
