package leak_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"major666/internal/brand"
	"major666/internal/core/options"
	"major666/internal/leak"
	"major666/internal/secrets"
)

func newBuilder(t *testing.T) *leak.Builder {
	t.Helper()
	opts := options.DefaultOptions()
	set, err := secrets.Generate(opts)
	if err != nil {
		t.Fatalf("secrets.Generate returned an error: %v", err)
	}
	return leak.New(brand.New(opts), set, opts)
}

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"/.env":                         ".env",
		".env":                          ".env",
		"//.env":                        ".env",
		"/./.env":                       ".env",
		"/static/.env":                  "static/.env",
		"/assets/../.env":               ".env",
		"/static/../.env":               ".env",
		"/../../.env":                   ".env",
		"/%2eenv":                       ".env",
		"/%252eenv":                     ".env",
		"/.env%00.txt":                  ".env",
		"/..%2f.env":                    ".env",
		"/config/production.yaml":       "config/production.yaml",
		"/CONFIG/production.yaml":       "CONFIG/production.yaml",
		"/.git/HEAD":                    ".git/HEAD",
		"/.ssh/id_rsa":                  ".ssh/id_rsa",
		"/docker-compose.yml":           "docker-compose.yml",
		"/backup/2026-01-01-app.sql.gz": "backup/2026-01-01-app.sql.gz",
		"/.env?foo=bar":                 ".env",
		"/.env#frag":                    ".env",
		"/":                             "",
		"":                              "",
		"/   ":                          "   ",
	}

	for raw, want := range cases {
		if got := leak.Normalize(raw); got != want {
			t.Fatalf("Normalize(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestNormalizeHandlesBackslashes(t *testing.T) {
	if got := leak.Normalize(`\..\.env`); got != ".env" {
		t.Fatalf(`Normalize(\..\.env) = %q, want .env`, got)
	}
	if got := leak.Normalize(`static\.env`); got != "static/.env" {
		t.Fatalf(`Normalize(static\.env) = %q, want static/.env`, got)
	}
}

func TestEveryListedPathIsServed(t *testing.T) {
	builder := newBuilder(t)

	required := []string{
		"/.env",
		"/static/.env",
		"/assets/../.env",
		"/config/production.yaml",
		"/.git/config",
		"/.git/HEAD",
		"/.aws/credentials",
		"/.ssh/id_rsa",
		"/docker-compose.yml",
		"/backup/2026-01-01-somewhere.sql.gz",
		"/.well-known/security.txt",
	}

	for _, path := range required {
		payload, ok := builder.Lookup(path)
		if !ok {
			t.Fatalf("%s is not served", path)
		}
		if len(payload.Body) == 0 {
			t.Fatalf("%s returned an empty body", path)
		}
		if payload.ContentType == "" {
			t.Fatalf("%s has no content type", path)
		}
		if payload.Label == "" {
			t.Fatalf("%s has no label", path)
		}
	}
}

func TestTraversalVariantsShareOnePayload(t *testing.T) {
	builder := newBuilder(t)

	base, ok := builder.Lookup("/.env")
	if !ok {
		t.Fatal("/.env is not served")
	}

	variants := []string{
		"/.env",
		"/static/.env",
		"/assets/../.env",
		"/%2eenv",
		"/%252eenv",
		"/.env%00.txt",
		"/..%2f.env",
		"/./.env",
		"//.env",
		"/config/../.env",
	}
	for _, variant := range variants {
		payload, ok := builder.Lookup(variant)
		if !ok {
			t.Fatalf("%s is not served", variant)
		}
		if !bytes.Equal(payload.Body, base.Body) {
			t.Fatalf("%s resolved to a different payload", variant)
		}
		if payload.Label != base.Label {
			t.Fatalf("%s resolved to label %q, want %q", variant, payload.Label, base.Label)
		}
	}
}

func TestUnknownPathIsNotServed(t *testing.T) {
	builder := newBuilder(t)

	for _, path := range []string{"/", "", "/index.html", "/wp-admin/", "/backup/notes.txt", "/.env.bak"} {
		if payload, ok := builder.Lookup(path); ok {
			t.Fatalf("%q was served as %q", path, payload.Label)
		}
	}
}

func TestEnvAndYAMLAgree(t *testing.T) {
	builder := newBuilder(t)

	envPayload, ok := builder.Lookup("/.env")
	if !ok {
		t.Fatal("/.env is not served")
	}
	yamlPayload, ok := builder.Lookup("/config/production.yaml")
	if !ok {
		t.Fatal("/config/production.yaml is not served")
	}

	env := string(envPayload.Body)
	yaml := string(yamlPayload.Body)

	envHost := envValue(env, "DB_HOST")
	yamlHost := firstYAMLValue(yaml, "host:")
	if envHost == "" || yamlHost == "" {
		t.Fatalf("could not extract the database host, env=%q yaml=%q", envHost, yamlHost)
	}
	if envHost != yamlHost {
		t.Fatalf(".env DB_HOST %q disagrees with production.yaml host %q", envHost, yamlHost)
	}

	envName := envValue(env, "DB_DATABASE")
	if envName == "" || !strings.Contains(yaml, "name: "+envName) {
		t.Fatalf(".env DB_DATABASE %q does not appear in production.yaml", envName)
	}
	envUser := envValue(env, "DB_USERNAME")
	if envUser == "" || !strings.Contains(yaml, "user: "+envUser) {
		t.Fatalf(".env DB_USERNAME %q does not appear in production.yaml", envUser)
	}
	envRedis := envValue(env, "REDIS_HOST")
	if envRedis == "" || !strings.Contains(yaml, envRedis) {
		t.Fatalf(".env REDIS_HOST %q does not appear in production.yaml", envRedis)
	}
}

func TestLeaksReportCredentialIDs(t *testing.T) {
	builder := newBuilder(t)

	cases := map[string]bool{
		"/.env":                     true,
		"/.aws/credentials":         true,
		"/.ssh/id_rsa":              true,
		"/docker-compose.yml":       true,
		"/backup/2026-01-01.sql.gz": true,
		"/.git/config":              false,
		"/.git/HEAD":                false,
		"/.well-known/security.txt": false,
	}

	for path, wantIDs := range cases {
		payload, ok := builder.Lookup(path)
		if !ok {
			t.Fatalf("%s is not served", path)
		}
		if wantIDs && len(payload.CredentialIDs) == 0 {
			t.Fatalf("%s exposes no credential ids", path)
		}
		if !wantIDs && len(payload.CredentialIDs) != 0 {
			t.Fatalf("%s should expose no credential ids, got %v", path, payload.CredentialIDs)
		}
		for _, id := range payload.CredentialIDs {
			if id == "" {
				t.Fatalf("%s reports an empty credential id", path)
			}
		}
	}
}

func TestDotEnvExposesEveryCredentialExceptTheSSHKey(t *testing.T) {
	opts := options.DefaultOptions()
	set, err := secrets.Generate(opts)
	if err != nil {
		t.Fatalf("secrets.Generate returned an error: %v", err)
	}
	builder := leak.New(brand.New(opts), set, opts)

	payload, ok := builder.Lookup("/.env")
	if !ok {
		t.Fatal("/.env is not served")
	}
	if len(payload.CredentialIDs) != len(secrets.Kinds())-1 {
		t.Fatalf(".env exposes %d credential ids, want %d", len(payload.CredentialIDs), len(secrets.Kinds())-1)
	}

	body := string(payload.Body)
	for _, kind := range secrets.Kinds() {
		if kind == secrets.SSHPrivateKey {
			continue
		}
		credential := set.MustGet(kind)
		if !strings.Contains(body, credential.Value) {
			t.Fatalf(".env does not contain the %s value", kind)
		}
	}
	if strings.Contains(body, set.MustGet(secrets.SSHPrivateKey).Value) {
		t.Fatal(".env contains the ssh key, which belongs in .ssh/id_rsa only")
	}
}

func TestBackupIsRealGzip(t *testing.T) {
	builder := newBuilder(t)

	payload, ok := builder.Lookup("/backup/2024-06-01-kestrel_prod.sql.gz")
	if !ok {
		t.Fatal("the backup is not served")
	}
	if len(payload.Body) < 2 {
		t.Fatalf("the backup is only %d bytes", len(payload.Body))
	}
	if payload.Body[0] != 0x1f || payload.Body[1] != 0x8b {
		t.Fatalf("the backup does not start with the gzip magic bytes: %x", payload.Body[:2])
	}

	reader, err := gzip.NewReader(bytes.NewReader(payload.Body))
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	defer reader.Close()

	plain, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("reading the gzip payload failed: %v", err)
	}
	text := string(plain)
	for _, want := range []string{"PostgreSQL database dump", "CREATE TABLE public.api_keys", "COPY public.users"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the dump is missing %q", want)
		}
	}
}

func TestBackupIsByteStable(t *testing.T) {
	opts := options.DefaultOptions()
	set, err := secrets.Generate(opts)
	if err != nil {
		t.Fatalf("secrets.Generate returned an error: %v", err)
	}
	br := brand.New(opts)

	first, ok := leak.New(br, set, opts).Lookup("/backup/a.sql.gz")
	if !ok {
		t.Fatal("the backup is not served")
	}
	second, ok := leak.New(br, set, opts).Lookup("/backup/b.sql.gz")
	if !ok {
		t.Fatal("the backup is not served")
	}
	if !bytes.Equal(first.Body, second.Body) {
		t.Fatal("two builders produced different backup bytes, the gzip timestamp is probably not pinned")
	}
}

func TestSecurityTxtLooksReal(t *testing.T) {
	builder := newBuilder(t)
	payload, ok := builder.Lookup("/.well-known/security.txt")
	if !ok {
		t.Fatal("security.txt is not served")
	}
	body := string(payload.Body)
	for _, want := range []string{"Contact: mailto:security@", "Expires:", "Preferred-Languages:"} {
		if !strings.Contains(body, want) {
			t.Fatalf("security.txt is missing %q", want)
		}
	}
}

func TestPathsAreSortedAndUnique(t *testing.T) {
	builder := newBuilder(t)
	paths := builder.Paths()
	if len(paths) == 0 {
		t.Fatal("Paths returned nothing")
	}
	seen := map[string]bool{}
	for i, path := range paths {
		if !strings.HasPrefix(path, "/") {
			t.Fatalf("path %q does not start with a slash", path)
		}
		if seen[path] {
			t.Fatalf("duplicate path %q", path)
		}
		seen[path] = true
		if i > 0 && paths[i-1] > path {
			t.Fatalf("Paths is not sorted at %d", i)
		}
	}
}

func TestFactsAreConsistentWithTheLeakedFiles(t *testing.T) {
	builder := newBuilder(t)
	f := builder.Facts()
	if f == nil {
		t.Fatal("Facts returned nothing")
	}
	if f["db_host"] == "" || f["domain"] == "" || f["instance_id"] == "" {
		t.Fatalf("facts are incomplete: %v", f)
	}

	envPayload, _ := builder.Lookup("/.env")
	if got := envValue(string(envPayload.Body), "DB_HOST"); got != f["db_host"] {
		t.Fatalf(".env DB_HOST %q disagrees with facts %q", got, f["db_host"])
	}
}

func TestNilBuilderIsSafe(t *testing.T) {
	var builder *leak.Builder
	if _, ok := builder.Lookup("/.env"); ok {
		t.Fatal("nil Lookup reported a hit")
	}
	if got := builder.Paths(); got != nil {
		t.Fatalf("nil Paths = %v", got)
	}
	if got := builder.Facts(); got != nil {
		t.Fatalf("nil Facts = %v", got)
	}
}

// envValue pulls KEY=value out of a dotenv body.
func envValue(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, key+"=") {
			return strings.TrimPrefix(line, key+"=")
		}
	}
	return ""
}

// firstYAMLValue pulls the first "key: value" out of a YAML body.
func firstYAMLValue(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, key) {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, key))
		}
	}
	return ""
}
