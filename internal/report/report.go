// Package report turns raw evidence into something a human can read and a
// prosecutor can follow.
//
// It is a pure function over parsed records. It opens no files and starts no
// servers, so the same logic is used by the command line tool, by a test and by
// anything else that already holds a slice of records.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"major666/internal/evidence"
)

// AddressCount summarises one source address.
type AddressCount struct {
	Address   string    `json:"address"`
	Requests  int       `json:"requests"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// PathCount summarises one requested path.
type PathCount struct {
	Path     string `json:"path"`
	Requests int    `json:"requests"`
	Failed   int    `json:"failed"`
}

// RuleCount summarises one detection rule.
type RuleCount struct {
	Rule  string `json:"rule"`
	Count int    `json:"count"`
}

// TimelineBucket is one hour of activity.
type TimelineBucket struct {
	Start    time.Time `json:"start"`
	Requests int       `json:"requests"`
}

// Attribution is the chain for one credential. It names the leak that exposed
// the secret and the address that later used it, which is the whole point of
// keeping evidence in the first place.
type Attribution struct {
	CredentialID string    `json:"credential_id"`
	ExposedBy    []string  `json:"exposed_by"`
	ExposedAt    time.Time `json:"exposed_at"`
	UsedBy       []string  `json:"used_by"`
	UsedAt       time.Time `json:"used_at"`
	UseCount     int       `json:"use_count"`
	PivotSeconds int64     `json:"pivot_seconds"`
}

// Summary is the whole report.
type Summary struct {
	Generated       time.Time        `json:"generated"`
	TotalRequests   int              `json:"total_requests"`
	UniqueAddresses int              `json:"unique_addresses"`
	UniqueSessions  int              `json:"unique_sessions"`
	FirstSeen       time.Time        `json:"first_seen"`
	LastSeen        time.Time        `json:"last_seen"`
	TotalBytes      int64            `json:"total_bytes"`
	Failed          int              `json:"failed_requests"`
	DwellTotalMS    int64            `json:"dwell_total_ms"`
	DwellAvgMS      int64            `json:"dwell_avg_ms"`
	DwellMaxMS      int64            `json:"dwell_max_ms"`
	SlowestPath     string           `json:"slowest_path"`
	TopAddresses    []AddressCount   `json:"top_addresses"`
	TopPaths        []PathCount      `json:"top_paths"`
	Rules           []RuleCount      `json:"rules"`
	Attributions    []Attribution    `json:"attributions"`
	Timeline        []TimelineBucket `json:"timeline"`
}

// Build computes a summary from records. The order of the input does not matter.
func Build(records []evidence.Record) Summary {
	summary := Summary{Generated: time.Now().UTC()}

	if len(records) == 0 {
		return summary
	}

	var dwellSamples int
	var dwellSlowest int64
	addresses := map[string]*AddressCount{}
	sessions := map[string]bool{}
	paths := map[string]*PathCount{}
	rules := map[string]int{}
	attributions := map[string]*Attribution{}
	buckets := map[time.Time]int{}

	for _, record := range records {
		summary.TotalRequests++
		summary.TotalBytes += int64(record.ResponseBytes)
		if record.Status >= 400 {
			summary.Failed++
		}

		if record.DwellMS > 0 {
			dwellSamples++
			summary.DwellTotalMS += record.DwellMS
			if record.DwellMS > summary.DwellMaxMS {
				summary.DwellMaxMS = record.DwellMS
			}
			if record.DwellMS > dwellSlowest {
				dwellSlowest = record.DwellMS
				summary.SlowestPath = record.Path
			}
		}

		if !record.Timestamp.IsZero() {
			if summary.FirstSeen.IsZero() || record.Timestamp.Before(summary.FirstSeen) {
				summary.FirstSeen = record.Timestamp
			}
			if summary.LastSeen.IsZero() || record.Timestamp.After(summary.LastSeen) {
				summary.LastSeen = record.Timestamp
			}
			buckets[record.Timestamp.UTC().Truncate(time.Hour)]++
		}

		if record.RemoteIP != "" {
			entry, ok := addresses[record.RemoteIP]
			if !ok {
				entry = &AddressCount{Address: record.RemoteIP, FirstSeen: record.Timestamp}
				addresses[record.RemoteIP] = entry
			}
			entry.Requests++
			if !record.Timestamp.IsZero() {
				if entry.FirstSeen.IsZero() || record.Timestamp.Before(entry.FirstSeen) {
					entry.FirstSeen = record.Timestamp
				}
				if record.Timestamp.After(entry.LastSeen) {
					entry.LastSeen = record.Timestamp
				}
			}
		}

		if record.SessionID != "" {
			sessions[record.SessionID] = true
		}

		if record.Path != "" {
			entry, ok := paths[record.Path]
			if !ok {
				entry = &PathCount{Path: record.Path}
				paths[record.Path] = entry
			}
			entry.Requests++
			if record.Status >= 400 {
				entry.Failed++
			}
		}

		if record.MatchedRule != "" {
			rules[record.MatchedRule]++
		}

		for _, id := range record.ExposedIDs {
			if id == "" {
				continue
			}
			entry := attributionFor(attributions, id)
			if record.Path != "" {
				entry.ExposedBy = appendUnique(entry.ExposedBy, record.Path)
			}
			if !record.Timestamp.IsZero() && (entry.ExposedAt.IsZero() || record.Timestamp.Before(entry.ExposedAt)) {
				entry.ExposedAt = record.Timestamp
			}
		}

		for _, id := range record.PresentedIDs {
			if id == "" {
				continue
			}
			entry := attributionFor(attributions, id)
			entry.UseCount++
			if record.RemoteIP != "" {
				entry.UsedBy = appendUnique(entry.UsedBy, record.RemoteIP)
			}
			if !record.Timestamp.IsZero() && (entry.UsedAt.IsZero() || record.Timestamp.Before(entry.UsedAt)) {
				entry.UsedAt = record.Timestamp
			}
		}
	}

	summary.UniqueAddresses = len(addresses)
	summary.UniqueSessions = len(sessions)
	if dwellSamples > 0 {
		summary.DwellAvgMS = summary.DwellTotalMS / int64(dwellSamples)
	}

	for _, entry := range addresses {
		summary.TopAddresses = append(summary.TopAddresses, *entry)
	}
	sort.Slice(summary.TopAddresses, func(i, j int) bool {
		if summary.TopAddresses[i].Requests != summary.TopAddresses[j].Requests {
			return summary.TopAddresses[i].Requests > summary.TopAddresses[j].Requests
		}
		return summary.TopAddresses[i].Address < summary.TopAddresses[j].Address
	})

	for _, entry := range paths {
		summary.TopPaths = append(summary.TopPaths, *entry)
	}
	sort.Slice(summary.TopPaths, func(i, j int) bool {
		if summary.TopPaths[i].Requests != summary.TopPaths[j].Requests {
			return summary.TopPaths[i].Requests > summary.TopPaths[j].Requests
		}
		return summary.TopPaths[i].Path < summary.TopPaths[j].Path
	})

	for rule, count := range rules {
		summary.Rules = append(summary.Rules, RuleCount{Rule: rule, Count: count})
	}
	sort.Slice(summary.Rules, func(i, j int) bool {
		if summary.Rules[i].Count != summary.Rules[j].Count {
			return summary.Rules[i].Count > summary.Rules[j].Count
		}
		return summary.Rules[i].Rule < summary.Rules[j].Rule
	})

	for _, entry := range attributions {
		if !entry.ExposedAt.IsZero() && !entry.UsedAt.IsZero() && entry.UsedAt.After(entry.ExposedAt) {
			entry.PivotSeconds = int64(entry.UsedAt.Sub(entry.ExposedAt).Seconds())
		}
		summary.Attributions = append(summary.Attributions, *entry)
	}
	sort.Slice(summary.Attributions, func(i, j int) bool {
		if summary.Attributions[i].UseCount != summary.Attributions[j].UseCount {
			return summary.Attributions[i].UseCount > summary.Attributions[j].UseCount
		}
		return summary.Attributions[i].CredentialID < summary.Attributions[j].CredentialID
	})

	for start, count := range buckets {
		summary.Timeline = append(summary.Timeline, TimelineBucket{Start: start, Requests: count})
	}
	sort.Slice(summary.Timeline, func(i, j int) bool {
		return summary.Timeline[i].Start.Before(summary.Timeline[j].Start)
	})

	return summary
}

// attributionFor returns the existing entry or creates one.
func attributionFor(entries map[string]*Attribution, id string) *Attribution {
	entry, ok := entries[id]
	if !ok {
		entry = &Attribution{CredentialID: id}
		entries[id] = entry
	}
	return entry
}

// appendUnique adds value when it is not already present.
func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

// stampLayout is a colon free timestamp layout, because the house style bans
// colons in anything a human reads.
const stampLayout = "2006-01-02T150405Z"

// JSON encodes the summary.
func (s Summary) JSON() ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}

// Text renders the summary for a terminal.
func (s Summary) Text() string {
	var b strings.Builder

	b.WriteString("major666 evidence report\n")
	fmt.Fprintf(&b, "generated %s\n\n", s.Generated.Format(stampLayout))

	if s.TotalRequests == 0 {
		b.WriteString("no records found\n")
		return b.String()
	}

	b.WriteString("overview\n")
	fmt.Fprintf(&b, "  requests         %d\n", s.TotalRequests)
	fmt.Fprintf(&b, "  failed requests  %d\n", s.Failed)
	fmt.Fprintf(&b, "  unique addresses %d\n", s.UniqueAddresses)
	fmt.Fprintf(&b, "  sessions         %d\n", s.UniqueSessions)
	fmt.Fprintf(&b, "  bytes served     %d\n", s.TotalBytes)
	fmt.Fprintf(&b, "  first seen       %s\n", s.FirstSeen.Format(stampLayout))
	fmt.Fprintf(&b, "  last seen        %s\n", s.LastSeen.Format(stampLayout))
	b.WriteString("\n")

	// Dwell time separates a scanner from a person. A machine that sprays ten
	// thousand paths and leaves in under a millisecond is not reading anything.
	// Somebody who waits on a page and then comes back with a key is.
	b.WriteString("dwell time\n")
	fmt.Fprintf(&b, "  total            %dms\n", s.DwellTotalMS)
	fmt.Fprintf(&b, "  average          %dms\n", s.DwellAvgMS)
	fmt.Fprintf(&b, "  maximum          %dms\n", s.DwellMaxMS)
	if s.SlowestPath != "" {
		fmt.Fprintf(&b, "  slowest path     %s\n", s.SlowestPath)
	}
	b.WriteString("\n")

	if len(s.TopAddresses) > 0 {
		b.WriteString("top addresses\n")
		for _, entry := range s.TopAddresses {
			fmt.Fprintf(&b, "  %-18s %6d requests  last seen %s\n",
				entry.Address, entry.Requests, entry.LastSeen.Format(stampLayout))
		}
		b.WriteString("\n")
	}

	if len(s.TopPaths) > 0 {
		b.WriteString("top paths\n")
		for _, entry := range s.TopPaths {
			fmt.Fprintf(&b, "  %-40s %6d requests  %d failed\n", entry.Path, entry.Requests, entry.Failed)
		}
		b.WriteString("\n")
	}

	if len(s.Rules) > 0 {
		b.WriteString("detections\n")
		for _, entry := range s.Rules {
			fmt.Fprintf(&b, "  %-40s %6d\n", entry.Rule, entry.Count)
		}
		b.WriteString("\n")
	}

	if len(s.Attributions) > 0 {
		b.WriteString("credential attribution\n")
		for _, entry := range s.Attributions {
			fmt.Fprintf(&b, "  %s\n", entry.CredentialID)
			if len(entry.ExposedBy) > 0 {
				fmt.Fprintf(&b, "    exposed by %s at %s\n",
					strings.Join(entry.ExposedBy, ", "), entry.ExposedAt.Format(stampLayout))
			} else {
				b.WriteString("    exposed by an unknown path\n")
			}
			if entry.UseCount > 0 {
				fmt.Fprintf(&b, "    used by %s %d times, first at %s\n",
					strings.Join(entry.UsedBy, ", "), entry.UseCount, entry.UsedAt.Format(stampLayout))
				if entry.PivotSeconds > 0 {
					fmt.Fprintf(&b, "    pivot took %s\n", (time.Duration(entry.PivotSeconds) * time.Second).String())
				}
			} else {
				b.WriteString("    never used\n")
			}
		}
		b.WriteString("\n")
	}

	if len(s.Timeline) > 0 {
		b.WriteString("timeline\n")
		for _, bucket := range s.Timeline {
			fmt.Fprintf(&b, "  %s  %d requests\n", bucket.Start.Format("2006-01-02T15"), bucket.Requests)
		}
		b.WriteString("\n")
	}

	return b.String()
}
