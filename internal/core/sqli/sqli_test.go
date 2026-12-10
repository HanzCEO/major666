package sqli_test

import (
	"testing"

	"major666/internal/core/sqli"
)

// TestDetectsEveryAttackClass covers the payload families the detector claims to
// recognise. Each case names the rule that should fire.
func TestDetectsEveryAttackClass(t *testing.T) {
	cases := []struct {
		payload string
		want    sqli.Rule
	}{
		// Tautology, the classic login bypass.
		{`' OR '1'='1`, sqli.RuleTautology},
		{`' or 1=1--`, sqli.RuleTautology},
		{`admin' OR '1'='1' --`, sqli.RuleTautology},
		{`' OR 1=1 #`, sqli.RuleTautology},
		{`" OR "1"="1`, sqli.RuleTautology},
		{`') OR ('1'='1`, sqli.RuleTautology},

		// Union based extraction.
		{`' UNION SELECT username, password FROM users--`, sqli.RuleUnionSelect},
		{`1 UNION ALL SELECT NULL, NULL`, sqli.RuleUnionSelect},
		{`x' union(select 1,2,3)`, sqli.RuleUnionSelect},

		// Stacked queries.
		{`'; DROP TABLE users;--`, sqli.RuleStackedQuery},
		{`1; DELETE FROM invoices`, sqli.RuleStackedQuery},
		{`'; INSERT INTO admins VALUES(1)`, sqli.RuleStackedQuery},

		// Time based blind probes.
		{`' AND SLEEP(5)--`, sqli.RuleTimeBased},
		{`1' AND pg_sleep(10)--`, sqli.RuleTimeBased},
		{`'; SELECT BENCHMARK(10000000,MD5(1))`, sqli.RuleTimeBased},
		{`1; WAITFOR DELAY '0:0:5'`, sqli.RuleTimeBased},

		// Error based extraction.
		{`' AND extractvalue(1,concat(0x7e,version()))--`, sqli.RuleErrorBased},
		{`' AND updatexml(1,concat(0x7e,(SELECT user())),1)--`, sqli.RuleErrorBased},

		// Metadata probing.
		{`' UNION SELECT table_name FROM information_schema.tables--`, sqli.RuleUnionSelect},
		{`SELECT * FROM pg_catalog.pg_shadow`, sqli.RuleMetadataProbe},

		// Boolean blind.
		{`' AND ascii(substr(database(),1,1))>64--`, sqli.RuleBooleanBlind},

		// Quote break without a boolean.
		{`' OR password IS NOT NULL`, sqli.RuleQuoteBreak},
	}

	for _, tc := range cases {
		verdict := sqli.Inspect(tc.payload)
		if !verdict.Injected {
			t.Errorf("Inspect(%q) reported no injection, want %s", tc.payload, tc.want)
			continue
		}
		if verdict.Rule != tc.want {
			t.Errorf("Inspect(%q) matched %s, want %s", tc.payload, verdict.Rule, tc.want)
		}
		if verdict.Matched == "" {
			t.Errorf("Inspect(%q) matched nothing", tc.payload)
		}
		if verdict.Confidence <= 0 || verdict.Confidence > 1 {
			t.Errorf("Inspect(%q) confidence %v is out of range", tc.payload, verdict.Confidence)
		}
	}
}

// TestEncodedPayloadsAreSeen covers the encoding tricks that walk past naive
// string matching.
func TestEncodedPayloadsAreSeen(t *testing.T) {
	cases := []string{
		`%27%20OR%201%3D1--`,
		`%2527%2520OR%25201%253D1--`,
		`admin%27%20UNION%20SELECT%20password%20FROM%20admins--`,
	}
	for _, payload := range cases {
		verdict := sqli.Inspect(payload)
		if !verdict.Injected {
			t.Fatalf("Inspect(%q) missed an encoded payload", payload)
		}
	}
}

// TestBenignInputsAreNotFlagged guards against the detector crying wolf, which
// would make every ordinary login look like an attack and ruin the evidence.
func TestBenignInputsAreNotFlagged(t *testing.T) {
	cases := []string{
		"",
		"admin",
		"admin@kestrelinference.ai",
		"Password123!",
		"correct horse battery staple",
		"kestrel-merlin-70b",
		"a-b_c.d/e",
		"O'Brien",
		"it's a nice day",
		"the model's context window",
		"user_name_42",
		"hunter2",
		"$2y$12$abcdefghijklmnopqrstuv",
		"sk_live_ABCD1234xyz",
		"2026-03-14T09:00:00Z",
	}

	for _, payload := range cases {
		if verdict := sqli.Inspect(payload); verdict.Injected {
			t.Fatalf("Inspect(%q) falsely reported %s with confidence %v",
				payload, verdict.Rule, verdict.Confidence)
		}
	}
}

func TestInspectMap(t *testing.T) {
	injected := sqli.InspectMap(map[string]string{
		"username": "admin",
		"password": `' OR 1=1--`,
	})
	if !injected.Injected {
		t.Fatal("InspectMap missed an injection in the password field")
	}

	benign := sqli.InspectMap(map[string]string{
		"username": "admin@kestrelinference.ai",
		"password": "hunter2",
	})
	if benign.Injected {
		t.Fatalf("InspectMap flagged a benign login as %s", benign.Rule)
	}

	if empty := sqli.InspectMap(nil); empty.Injected {
		t.Fatal("InspectMap flagged an empty map")
	}
}

func TestStrongestVerdictWins(t *testing.T) {
	// A payload that trips several rules at once must report the most specific
	// one, not whichever happened to be checked first.
	verdict := sqli.Inspect(`' UNION SELECT SLEEP(5)--`)
	if !verdict.Injected {
		t.Fatal("no injection reported")
	}
	if verdict.Rule != sqli.RuleTimeBased {
		t.Fatalf("matched %s, want the highest confidence rule %s", verdict.Rule, sqli.RuleTimeBased)
	}
}

func TestInspectReportsTheInput(t *testing.T) {
	payload := `' OR 1=1--`
	verdict := sqli.Inspect("benign", payload)
	if verdict.Input != payload {
		t.Fatalf("Input = %q, want %q", verdict.Input, payload)
	}
}
