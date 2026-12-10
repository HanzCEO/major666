// Package sqli recognises SQL injection attempts.
//
// This is a detector, not a filter. Nothing is blocked, because blocking an
// attacker is the opposite of the goal. The verdict decides which story the
// honeypot tells: a confirmed injection gets a signed admin session, a debug
// header showing the query that supposedly ran, and a console full of customer
// data. A failed login just gets a failed login.
//
// The rules are ordered from most specific to least, and the detector requires
// corroboration for the vague ones. A password containing an apostrophe is not
// an attack, but an apostrophe plus a boolean expression is.
//
// The package imports no HTTP and no framework.
package sqli

import (
	"net/url"
	"regexp"
	"strings"
)

// Rule names the pattern that matched.
type Rule string

// The recognised attack classes.
const (
	RuleNone          Rule = ""
	RuleTimeBased     Rule = "time_based"
	RuleUnionSelect   Rule = "union_select"
	RuleStackedQuery  Rule = "stacked_query"
	RuleErrorBased    Rule = "error_based"
	RuleTautology     Rule = "tautology"
	RuleCommentBreak  Rule = "comment_terminator"
	RuleMetadataProbe Rule = "metadata_probe"
	RuleQuoteBreak    Rule = "quote_break"
	RuleBooleanBlind  Rule = "boolean_blind"
)

// Verdict is the outcome of inspecting one or more inputs.
type Verdict struct {
	Injected   bool
	Rule       Rule
	Matched    string
	Confidence float64
	Input      string
}

// rule couples a compiled pattern with the name it reports.
type rule struct {
	name       Rule
	pattern    *regexp.Regexp
	confidence float64
	// needsQuote is set for rules that only make sense once the attacker has
	// broken out of a quoted string literal.
	needsQuote bool
}

// rules are evaluated in order. The first match wins, so the specific classes
// are listed before the vague ones.
var rules = []rule{
	{
		name:       RuleTimeBased,
		pattern:    regexp.MustCompile(`(?i)(\b(sleep|benchmark|pg_sleep|pg_sleep_for|dbms_pipe\.receive_message)\s*\()|(\bwaitfor\s+delay\b)`),
		confidence: 0.98,
	},
	{
		name:       RuleUnionSelect,
		pattern:    regexp.MustCompile(`(?i)\bunion\b[\s(]{1,4}(all\b[\s(]{1,4})?\bselect\b`),
		confidence: 0.97,
	},
	{
		name:       RuleStackedQuery,
		pattern:    regexp.MustCompile(`(?i);\s*(drop|insert|update|delete|create|alter|truncate|grant|revoke|select|shutdown|exec|execute)\b`),
		confidence: 0.96,
	},
	{
		name:       RuleErrorBased,
		pattern:    regexp.MustCompile(`(?i)\b(extractvalue|updatexml|xmltype|exp|geometrycollection)\s*\(`),
		confidence: 0.93,
	},
	{
		name:       RuleMetadataProbe,
		pattern:    regexp.MustCompile(`(?i)\b(information_schema|pg_catalog|pg_shadow|sysobjects|syscolumns|sqlite_master|all_tables)\b`),
		confidence: 0.9,
	},
	{
		name:       RuleTautology,
		pattern:    regexp.MustCompile(`(?i)(['"\x60]|\s)\s*(or|and)\s+['"\x60]?[0-9a-z_]+['"\x60]?\s*(=|<>|!=|like)\s*['"\x60]?[0-9a-z_]+`),
		confidence: 0.92,
	},
	{
		// A quoted literal compared against a quoted literal is the shape every
		// login bypass shares, even when the boolean keyword is hidden behind a
		// closing parenthesis.
		name:       RuleTautology,
		pattern:    regexp.MustCompile(`(?i)['"][0-9a-z_]{1,16}['"]\s*(=|<>|!=)\s*['"0-9a-z_]{1,16}`),
		confidence: 0.9,
	},
	{
		name:       RuleTautology,
		pattern:    regexp.MustCompile(`(?i)\b(or|and)\b\s*\(?\s*[0-9]+\s*=\s*[0-9]+`),
		confidence: 0.88,
		needsQuote: true,
	},
	{
		name:       RuleBooleanBlind,
		pattern:    regexp.MustCompile(`(?i)\b(and|or)\b\s*\(?\s*(substr|substring|ascii|char|length|mid)\s*\(`),
		confidence: 0.9,
		needsQuote: true,
	},
	{
		name:       RuleCommentBreak,
		pattern:    regexp.MustCompile(`(?i)(['"]\s*(--|#|/\*))|((--|#|/\*)\s*$)`),
		confidence: 0.8,
	},
	{
		name:       RuleQuoteBreak,
		pattern:    regexp.MustCompile(`(?i)['"]\s*\)*\s*(or|and|union|select|having|order\s+by|group\s+by)\b`),
		confidence: 0.85,
	},
}

// Inspect runs the rules over every supplied input and returns the strongest
// verdict. It never returns an error, because a honeypot must always be able to
// say something about what it saw.
func Inspect(inputs ...string) Verdict {
	best := Verdict{}
	for _, raw := range inputs {
		if raw == "" {
			continue
		}
		decoded := decode(raw)
		lower := strings.ToLower(decoded)
		quoted := hasQuote(decoded)

		for _, candidate := range rules {
			if candidate.needsQuote && !quoted {
				continue
			}
			location := candidate.pattern.FindStringIndex(lower)
			if location == nil {
				continue
			}
			matched := decoded[location[0]:location[1]]
			if candidate.confidence > best.Confidence {
				best = Verdict{
					Injected:   true,
					Rule:       candidate.name,
					Matched:    matched,
					Confidence: candidate.confidence,
					Input:      raw,
				}
			}
		}
	}
	return best
}

// InspectMap runs Inspect over a map of form fields, which is what a login
// handler actually has.
func InspectMap(fields map[string]string) Verdict {
	inputs := make([]string, 0, len(fields))
	for _, value := range fields {
		inputs = append(inputs, value)
	}
	return Inspect(inputs...)
}

// decode percent decodes up to three times so encoded payloads are still seen.
func decode(raw string) string {
	current := raw
	for attempt := 0; attempt < 3; attempt++ {
		decoded, err := url.QueryUnescape(current)
		if err != nil || decoded == current {
			break
		}
		current = decoded
	}
	return current
}

// hasQuote reports whether the input contains a quote character.
func hasQuote(s string) bool {
	return strings.ContainsAny(s, `'"`+"`")
}
