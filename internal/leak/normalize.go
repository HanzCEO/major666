package leak

import (
	"net/url"
	"path"
	"strings"
)

// Normalize reduces a requested path to the canonical key used for matching.
//
// Attackers do not ask for "/.env". They ask for "/static/.env", "/%2eenv",
// "/assets/../.env", "/.env%00.txt" and a dozen other spellings, and a honeypot
// that only recognises the tidy form collects almost nothing. Normalisation
// therefore percent decodes repeatedly, folds backslashes, and resolves dot
// segments so every spelling lands on one key.
func Normalize(raw string) string {
	if raw == "" {
		return ""
	}

	// Drop a query string or fragment, neither of which is part of the file path.
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}

	raw = strings.ReplaceAll(raw, "\\", "/")

	// Decode up to three times so double and triple encoded payloads resolve.
	for attempt := 0; attempt < 3; attempt++ {
		decoded, err := url.PathUnescape(raw)
		if err != nil || decoded == raw {
			break
		}
		raw = decoded
	}

	// Clean against a virtual root so traversal cannot escape upwards.
	cleaned := path.Clean("/" + strings.TrimLeft(raw, "/"))
	cleaned = strings.TrimPrefix(cleaned, "/")
	cleaned = strings.TrimSuffix(cleaned, "/")

	// A null byte truncates the name in plenty of old stacks, and attackers
	// still try "/.env%00.txt" because it used to work.
	if i := strings.IndexByte(cleaned, 0); i >= 0 {
		cleaned = cleaned[:i]
	}

	return cleaned
}
