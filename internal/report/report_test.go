package report_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"major666/internal/evidence"
	"major666/internal/report"
)

func fixture() []evidence.Record {
	base := time.Date(2026, 3, 14, 8, 0, 0, 0, time.UTC)
	return []evidence.Record{
		{
			Timestamp:     base,
			RemoteIP:      "203.0.113.9",
			SessionID:     "sess-1",
			Method:        "GET",
			Path:          "/.env",
			MatchedRule:   "leak/dotenv",
			Status:        200,
			ResponseBytes: 1200,
			DwellMS:       1200,
			ExposedIDs:    []string{"ABCD1234", "EF567890"},
		},
		{
			Timestamp:     base.Add(10 * time.Minute),
			RemoteIP:      "203.0.113.9",
			SessionID:     "sess-1",
			Method:        "GET",
			Path:          "/.ssh/id_rsa",
			MatchedRule:   "leak/ssh_private_key",
			Status:        200,
			ResponseBytes: 1700,
			DwellMS:       3400,
			ExposedIDs:    []string{"SSH11111"},
		},
		{
			Timestamp:     base.Add(30 * time.Minute),
			RemoteIP:      "203.0.113.9",
			SessionID:     "sess-1",
			Method:        "POST",
			Path:          "/admin/login",
			MatchedRule:   "tautology",
			Status:        200,
			ResponseBytes: 4000,
			DwellMS:       600,
		},
		{
			Timestamp:     base.Add(45 * time.Minute),
			RemoteIP:      "203.0.113.9",
			SessionID:     "sess-1",
			Method:        "POST",
			Path:          "/v1/chat/completions",
			Status:        200,
			ResponseBytes: 800,
			PresentedIDs:  []string{"ABCD1234"},
		},
		{
			Timestamp:     base.Add(46 * time.Minute),
			RemoteIP:      "198.51.100.4",
			SessionID:     "sess-2",
			Method:        "POST",
			Path:          "/v1/chat/completions",
			Status:        200,
			ResponseBytes: 800,
			PresentedIDs:  []string{"ABCD1234"},
		},
		{
			Timestamp: base.Add(50 * time.Minute),
			RemoteIP:  "198.51.100.4",
			SessionID: "sess-2",
			Method:    "GET",
			Path:      "/wp-admin/",
			Status:    404,
		},
	}
}

func TestBuildCountsTheBasics(t *testing.T) {
	summary := report.Build(fixture())

	if summary.TotalRequests != 6 {
		t.Fatalf("total requests = %d, want 6", summary.TotalRequests)
	}
	if summary.UniqueAddresses != 2 {
		t.Fatalf("unique addresses = %d, want 2", summary.UniqueAddresses)
	}
	if summary.UniqueSessions != 2 {
		t.Fatalf("unique sessions = %d, want 2", summary.UniqueSessions)
	}
	if summary.Failed != 1 {
		t.Fatalf("failed = %d, want 1", summary.Failed)
	}
	if summary.TotalBytes != int64(1200+1700+4000+800+800) {
		t.Fatalf("total bytes = %d", summary.TotalBytes)
	}
	if summary.FirstSeen.IsZero() || summary.LastSeen.IsZero() {
		t.Fatal("the time window is missing")
	}
	if !summary.LastSeen.After(summary.FirstSeen) {
		t.Fatal("last seen is not after first seen")
	}
}

func TestTopAddressesAreOrdered(t *testing.T) {
	summary := report.Build(fixture())
	if len(summary.TopAddresses) != 2 {
		t.Fatalf("top addresses = %d", len(summary.TopAddresses))
	}
	if summary.TopAddresses[0].Address != "203.0.113.9" {
		t.Fatalf("the busiest address is %q", summary.TopAddresses[0].Address)
	}
	if summary.TopAddresses[0].Requests != 4 {
		t.Fatalf("busiest address has %d requests", summary.TopAddresses[0].Requests)
	}
}

func TestRulesAreCounted(t *testing.T) {
	summary := report.Build(fixture())
	seen := map[string]int{}
	for _, entry := range summary.Rules {
		seen[entry.Rule] = entry.Count
	}
	if seen["leak/dotenv"] != 1 || seen["tautology"] != 1 || seen["leak/ssh_private_key"] != 1 {
		t.Fatalf("rules = %v", seen)
	}
}

// TestAttributionChainJoinsExposureToUse is the reason the evidence log exists.
func TestAttributionChainJoinsExposureToUse(t *testing.T) {
	summary := report.Build(fixture())

	var found *report.Attribution
	for i := range summary.Attributions {
		if summary.Attributions[i].CredentialID == "ABCD1234" {
			found = &summary.Attributions[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("no attribution for ABCD1234, got %+v", summary.Attributions)
	}

	if len(found.ExposedBy) != 1 || found.ExposedBy[0] != "/.env" {
		t.Fatalf("exposed by %v, want /.env", found.ExposedBy)
	}
	if found.ExposedAt.IsZero() {
		t.Fatal("the exposure time is missing")
	}
	if found.UseCount != 2 {
		t.Fatalf("use count = %d, want 2", found.UseCount)
	}
	if len(found.UsedBy) != 2 {
		t.Fatalf("used by %v", found.UsedBy)
	}
	if found.PivotSeconds != int64(45*time.Minute/time.Second) {
		t.Fatalf("pivot = %d seconds, want 2700", found.PivotSeconds)
	}

	// The SSH key leaked but was never used, and that distinction matters.
	for _, entry := range summary.Attributions {
		if entry.CredentialID == "SSH11111" {
			if entry.UseCount != 0 {
				t.Fatalf("the ssh key shows %d uses", entry.UseCount)
			}
			if len(entry.ExposedBy) != 1 || entry.ExposedBy[0] != "/.ssh/id_rsa" {
				t.Fatalf("ssh exposed by %v", entry.ExposedBy)
			}
		}
	}
}

func TestTimelineBuckets(t *testing.T) {
	summary := report.Build(fixture())
	if len(summary.Timeline) != 1 {
		t.Fatalf("timeline has %d buckets, want 1", len(summary.Timeline))
	}
	if summary.Timeline[0].Requests != 6 {
		t.Fatalf("the bucket holds %d requests", summary.Timeline[0].Requests)
	}
}

func TestTextContainsEverySection(t *testing.T) {
	text := report.Build(fixture()).Text()
	for _, want := range []string{
		"major666 evidence report",
		"overview",
		"top addresses",
		"top paths",
		"detections",
		"credential attribution",
		"timeline",
		"exposed by /.env",
		"used by 203.0.113.9",
		"pivot took",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("the report is missing %q\n%s", want, text)
		}
	}
	if strings.Contains(text, ":") {
		t.Fatalf("the report contains a colon, which the house style forbids\n%s", text)
	}
	if strings.Contains(text, ";") {
		t.Fatalf("the report contains a semicolon\n%s", text)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	summary := report.Build(fixture())
	encoded, err := summary.JSON()
	if err != nil {
		t.Fatalf("JSON returned an error: %v", err)
	}
	var decoded report.Summary
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("the JSON does not round trip: %v", err)
	}
	if decoded.TotalRequests != summary.TotalRequests {
		t.Fatalf("round trip lost requests, %d then %d", summary.TotalRequests, decoded.TotalRequests)
	}
	if len(decoded.Attributions) != len(summary.Attributions) {
		t.Fatal("round trip lost attributions")
	}
}

func TestEmptyReport(t *testing.T) {
	summary := report.Build(nil)
	if summary.TotalRequests != 0 {
		t.Fatalf("an empty report counted %d requests", summary.TotalRequests)
	}
	text := summary.Text()
	if !strings.Contains(text, "no records found") {
		t.Fatalf("text = %q", text)
	}
	if _, err := summary.JSON(); err != nil {
		t.Fatalf("JSON on an empty report failed: %v", err)
	}
}

// TestTextHasNoBannedPunctuation guards the house style at the output boundary.
// The report is read by a human, so it must not contain a colon, a semicolon or
// a dash used as a connector, and that includes any that would arrive from a
// detection rule name in the data.
func TestTextHasNoBannedPunctuation(t *testing.T) {
	records := fixture()
	// Exercise every rule naming style the honeypot actually produces.
	records[0].MatchedRule = "leak/dotenv"
	records[1].MatchedRule = "leak/ssh_private_key"
	records[2].MatchedRule = "tautology"
	records[3].MatchedRule = "union_select"

	text := report.Build(records).Text()

	for _, banned := range []string{":", ";", "\u2014", "\u2013", "\u2192", "\u00b7"} {
		if strings.Contains(text, banned) {
			t.Fatalf("the report contains %q\n%s", banned, text)
		}
	}
}

// TestDwellTimeIsReported covers the output the contract names explicitly. Dwell
// time is the field that separates a scanner from a person, so a report without
// it cannot tell an operator which addresses are worth reading.
func TestDwellTimeIsReported(t *testing.T) {
	summary := report.Build(fixture())

	// The fixture has three records with a dwell time and three without.
	if summary.DwellTotalMS != 1200+3400+600 {
		t.Fatalf("DwellTotalMS = %d, want 5200", summary.DwellTotalMS)
	}
	if summary.DwellAvgMS != 5200/3 {
		t.Fatalf("DwellAvgMS = %d, want %d", summary.DwellAvgMS, 5200/3)
	}
	if summary.DwellMaxMS != 3400 {
		t.Fatalf("DwellMaxMS = %d, want 3400", summary.DwellMaxMS)
	}
	if summary.SlowestPath != "/.ssh/id_rsa" {
		t.Fatalf("SlowestPath = %q, want /.ssh/id_rsa", summary.SlowestPath)
	}

	text := summary.Text()
	for _, want := range []string{
		"dwell time",
		"total            5200ms",
		"average          1733ms",
		"maximum          3400ms",
		"slowest path     /.ssh/id_rsa",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("the report is missing %q\n%s", want, text)
		}
	}

	// It must also survive the JSON path, because the handoff package uses it.
	encoded, err := summary.JSON()
	if err != nil {
		t.Fatalf("JSON returned an error: %v", err)
	}
	var decoded report.Summary
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("the JSON does not round trip: %v", err)
	}
	if decoded.DwellMaxMS != 3400 {
		t.Fatalf("DwellMaxMS did not survive JSON, got %d", decoded.DwellMaxMS)
	}
	if decoded.SlowestPath != "/.ssh/id_rsa" {
		t.Fatalf("SlowestPath did not survive JSON, got %q", decoded.SlowestPath)
	}
}

// TestDwellTimeWithNoSamples keeps the average honest when nothing measured a
// dwell time at all.
func TestDwellTimeWithNoSamples(t *testing.T) {
	records := fixture()
	for i := range records {
		records[i].DwellMS = 0
	}
	summary := report.Build(records)

	if summary.DwellTotalMS != 0 || summary.DwellAvgMS != 0 || summary.DwellMaxMS != 0 {
		t.Fatalf("dwell figures are not zero: total %d average %d maximum %d",
			summary.DwellTotalMS, summary.DwellAvgMS, summary.DwellMaxMS)
	}
	if summary.SlowestPath != "" {
		t.Fatalf("SlowestPath = %q, want empty", summary.SlowestPath)
	}
	if text := summary.Text(); !strings.Contains(text, "dwell time") {
		t.Fatalf("the dwell section vanished\n%s", text)
	}
}
