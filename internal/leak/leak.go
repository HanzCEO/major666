// Package leak builds the fake production files the honeypot offers up.
//
// This is a pure content package. It takes the brand and the credential set and
// produces byte payloads keyed by a normalised path. It does not import
// net/http, it does not know about requests, and it does not decide status
// codes. The HTTP layer asks for a path and gets bytes or nothing.
//
// Every payload reports which credential ids it exposes, which is what makes the
// attribution chain possible later. When a stolen key comes back in a Bearer
// header, the evidence log can name the exact file that leaked it.
package leak

import (
	"sort"
	"strings"

	"major666/internal/brand"
	"major666/internal/core/options"
	"major666/internal/secrets"
)

// Payload is one fake file served to an attacker.
type Payload struct {
	Path          string
	Label         string
	ContentType   string
	Body          []byte
	CredentialIDs []string
}

// Builder holds every payload for one instance. It is immutable after
// construction and therefore safe for concurrent use.
type Builder struct {
	facts    facts
	payloads map[string]Payload
	backup   Payload
}

// New renders every fake file up front. Doing the work once keeps request
// handling cheap and keeps the gzip dump stable across requests.
func New(br *brand.Brand, s *secrets.Set, opts options.Options) *Builder {
	f := newFacts(br, s, opts)
	builder := &Builder{
		facts:    f,
		payloads: make(map[string]Payload, 24),
	}

	register := func(key, label, contentType, body string, ids []string) {
		builder.payloads[key] = Payload{
			Path:          "/" + key,
			Label:         label,
			ContentType:   contentType,
			Body:          []byte(body),
			CredentialIDs: compactIDs(ids),
		}
	}

	dotenvBody, dotenvIDs := dotEnv(f, s)
	for _, key := range []string{".env", "static/.env", "config/.env", "assets/.env", ".env.local", ".env.production"} {
		register(key, "dotenv", "text/plain; charset=utf-8", dotenvBody, dotenvIDs)
	}

	yamlBody, yamlIDs := productionYAML(f, br)
	for _, key := range []string{"config/production.yaml", "config/production.yml", "production.yaml", "config/app.yaml"} {
		register(key, "production_config", "application/yaml; charset=utf-8", yamlBody, yamlIDs)
	}

	gitConfigBody, gitConfigIDs := gitConfig(f)
	for _, key := range []string{".git/config", ".git/config.ini"} {
		register(key, "git_config", "text/plain; charset=utf-8", gitConfigBody, gitConfigIDs)
	}

	gitHeadBody, gitHeadIDs := gitHead()
	for _, key := range []string{".git/HEAD", ".git/head", ".git/refs/heads/main"} {
		register(key, "git_head", "text/plain; charset=utf-8", gitHeadBody, gitHeadIDs)
	}

	awsBody, awsIDs := awsCredentials(f, s)
	for _, key := range []string{".aws/credentials", ".aws/config"} {
		register(key, "aws_credentials", "text/plain; charset=utf-8", awsBody, awsIDs)
	}

	sshBody, sshIDs := sshPrivateKey(s)
	for _, key := range []string{".ssh/id_rsa", ".ssh/deploy_key", "id_rsa"} {
		register(key, "ssh_private_key", "application/x-pem-file", sshBody, sshIDs)
	}

	composeBody, composeIDs := dockerCompose(f, s)
	for _, key := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} {
		register(key, "docker_compose", "application/yaml; charset=utf-8", composeBody, composeIDs)
	}

	securityBody, securityIDs := securityTxt(f)
	register(".well-known/security.txt", "security_txt", "text/plain; charset=utf-8", securityBody, securityIDs)

	dumpBody, dumpIDs := sqlDump(f, s, br)
	backupName := "backup/" + f.deployedAt.Format("2006-01-02") + "-" + f.dbName + ".sql.gz"
	builder.backup = Payload{
		Path:          "/" + backupName,
		Label:         "database_backup",
		ContentType:   "application/gzip",
		Body:          dumpBody,
		CredentialIDs: compactIDs(dumpIDs),
	}

	return builder
}

// Lookup resolves a raw request path to a payload.
func (b *Builder) Lookup(rawPath string) (Payload, bool) {
	if b == nil {
		return Payload{}, false
	}
	key := Normalize(rawPath)
	if key == "" {
		return Payload{}, false
	}
	if payload, ok := b.payloads[key]; ok {
		return payload, true
	}
	// Backups are matched by shape rather than by exact name, because an
	// attacker will guess yesterday's filename before they guess today's.
	if strings.HasPrefix(key, "backup/") && strings.HasSuffix(key, ".sql.gz") {
		payload := b.backup
		payload.Path = "/" + key
		return payload, true
	}
	return Payload{}, false
}

// Paths returns every canonical path the builder serves, sorted. It is used by
// the docs and by the report command to explain the surface.
func (b *Builder) Paths() []string {
	if b == nil {
		return nil
	}
	out := make([]string, 0, len(b.payloads)+1)
	for key := range b.payloads {
		out = append(out, "/"+key)
	}
	out = append(out, b.backup.Path)
	sort.Strings(out)
	return out
}

// Facts returns the derived deployment details, for handlers that want to stay
// consistent with the leaked files.
func (b *Builder) Facts() map[string]string {
	if b == nil {
		return nil
	}
	return map[string]string{
		"brand":         b.facts.brandName,
		"domain":        b.facts.domain,
		"environment":   b.facts.environment,
		"db_host":       b.facts.dbHost,
		"db_name":       b.facts.dbName,
		"db_user":       b.facts.dbUser,
		"redis_host":    b.facts.redisHost,
		"region":        b.facts.region,
		"bucket":        b.facts.bucket,
		"instance_id":   b.facts.instanceID,
		"api_base":      b.facts.apiBase,
		"gpu_pool":      b.facts.gpuPool,
		"primary_model": b.facts.primaryModel,
	}
}

// compactIDs drops empty entries and duplicates while preserving order.
func compactIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
