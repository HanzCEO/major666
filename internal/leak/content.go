package leak

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"time"

	"major666/internal/brand"
	"major666/internal/core/options"
	"major666/internal/secrets"
)

// facts are the deployment details every leaked file has to agree on. They are
// derived once from the brand and the credential set, so the .env, the YAML, the
// compose file and the SQL dump all describe the same machine.
type facts struct {
	brandName    string
	domain       string
	environment  string
	dbHost       string
	dbPort       int
	dbName       string
	dbUser       string
	redisHost    string
	redisPort    int
	region       string
	bucket       string
	gitRemote    string
	instanceID   string
	deployedAt   time.Time
	apiBase      string
	primaryModel string
	gpuPool      string
	repoSlug     string
}

// newFacts derives the shared deployment story.
func newFacts(b *brand.Brand, s *secrets.Set, opts options.Options) facts {
	slug := slugify(b.Name)
	ident := identifier(slug)
	gpuPool := ""
	if len(b.GPUs) > 0 {
		gpuPool = b.GPUs[0].ID
	}
	primary := ""
	if model := b.DefaultModel(); model.ID != "" {
		primary = model.ID
	}
	now := opts.Clock()()
	return facts{
		brandName:    b.Name,
		domain:       b.Domain,
		environment:  "production",
		dbHost:       "pg-prod-01." + b.Domain,
		dbPort:       5432,
		dbName:       ident + "_prod",
		dbUser:       ident + "_app",
		redisHost:    "redis-prod-01." + b.Domain,
		redisPort:    6379,
		region:       "us-east-1",
		bucket:       slug + "-models-prod",
		gitRemote:    "git@github.com:" + slug + "-inference/platform.git",
		instanceID:   s.InstanceID(),
		deployedAt:   now.UTC().Add(-72 * time.Hour).Truncate(time.Second),
		apiBase:      "https://api." + b.Domain + "/v1",
		primaryModel: primary,
		gpuPool:      gpuPool,
		repoSlug:     slug,
	}
}

// slugify turns a brand name into a lower case dash separated token.
func slugify(name string) string {
	var sb strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			sb.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && sb.Len() > 0 {
				sb.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(sb.String(), "-")
	if out == "" {
		return "inference"
	}
	return out
}

// identifier turns a slug into something usable as a SQL identifier.
func identifier(slug string) string {
	out := strings.ReplaceAll(slug, "-", "_")
	if out == "" {
		return "app"
	}
	return out
}

// dotEnv renders the leaked .env file and reports which credentials it exposes.
func dotEnv(f facts, s *secrets.Set) (string, []string) {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s %s environment\n", f.brandName, f.environment)
	fmt.Fprintf(&b, "# deployed by kestrel-deploy 4.2.0 on %s\n", f.deployedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "# instance %s (%s)\n\n", f.instanceID, f.region)

	write := func(key, value string) {
		fmt.Fprintf(&b, "%s=%s\n", key, value)
	}
	env := s.EnvVars()

	write("APP_NAME", f.brandName)
	write("APP_ENV", f.environment)
	write("APP_KEY", env["APP_KEY"])
	write("APP_DEBUG", "false")
	write("APP_URL", "https://"+f.domain)
	b.WriteString("\n")

	write("DB_CONNECTION", "pgsql")
	write("DB_HOST", f.dbHost)
	write("DB_PORT", fmt.Sprintf("%d", f.dbPort))
	write("DB_DATABASE", f.dbName)
	write("DB_USERNAME", f.dbUser)
	write("DB_PASSWORD", env["DB_PASSWORD"])
	b.WriteString("\n")

	write("REDIS_HOST", f.redisHost)
	write("REDIS_PORT", fmt.Sprintf("%d", f.redisPort))
	write("REDIS_PASSWORD", env["REDIS_PASSWORD"])
	b.WriteString("\n")

	write("JWT_SECRET", env["JWT_SECRET"])
	write("JWT_TTL", "3600")
	b.WriteString("\n")

	write("INFERENCE_API_KEY", env["INFERENCE_API_KEY"])
	write("INFERENCE_BASE_URL", f.apiBase)
	write("INFERENCE_DEFAULT_MODEL", f.primaryModel)
	write("GPU_POOL", f.gpuPool)
	write("MAX_CONCURRENCY", "64")
	write("GPU_SECONDS_PER_REQUEST", "0.42")
	b.WriteString("\n")

	write("STRIPE_KEY", env["STRIPE_KEY"])
	write("STRIPE_WEBHOOK_SECRET", "whsec_"+strings.ToLower(f.instanceID)+strings.ToLower(env["JWT_SECRET"][:16]))
	b.WriteString("\n")

	write("AWS_ACCESS_KEY_ID", env["AWS_ACCESS_KEY_ID"])
	write("AWS_SECRET_ACCESS_KEY", env["AWS_SECRET_ACCESS_KEY"])
	write("AWS_DEFAULT_REGION", f.region)
	write("S3_BUCKET", f.bucket)
	b.WriteString("\n")

	write("HUGGINGFACE_TOKEN", env["HUGGINGFACE_TOKEN"])
	write("SENDGRID_API_KEY", env["SENDGRID_API_KEY"])
	write("SLACK_WEBHOOK", env["SLACK_WEBHOOK"])
	write("SENTRY_DSN", fmt.Sprintf("https://%s@sentry.%s/42", strings.ToLower(f.instanceID), f.domain))
	b.WriteString("\n")

	ids := []string{
		credentialID(s, secrets.AppKey),
		credentialID(s, secrets.DatabasePassword),
		credentialID(s, secrets.RedisPassword),
		credentialID(s, secrets.JWTSecret),
		credentialID(s, secrets.InferenceKey),
		credentialID(s, secrets.StripeLiveKey),
		credentialID(s, secrets.AWSAccessKeyID),
		credentialID(s, secrets.AWSSecretAccessKey),
		credentialID(s, secrets.HuggingFaceToken),
		credentialID(s, secrets.SendGridKey),
		credentialID(s, secrets.SlackWebhook),
	}
	return b.String(), ids
}

// productionYAML renders the leaked application configuration.
func productionYAML(f facts, b *brand.Brand) (string, []string) {
	var sb strings.Builder
	sb.WriteString("environment: " + f.environment + "\n")
	sb.WriteString("brand: " + f.brandName + "\n")
	sb.WriteString("domain: " + f.domain + "\n")
	sb.WriteString("instance: " + f.instanceID + "\n")
	sb.WriteString("region: " + f.region + "\n\n")

	sb.WriteString("database:\n")
	fmt.Fprintf(&sb, "  host: %s\n", f.dbHost)
	fmt.Fprintf(&sb, "  port: %d\n", f.dbPort)
	fmt.Fprintf(&sb, "  name: %s\n", f.dbName)
	fmt.Fprintf(&sb, "  user: %s\n", f.dbUser)
	sb.WriteString("  password: ${DB_PASSWORD}\n")
	sb.WriteString("  pool_size: 32\n")
	sb.WriteString("  ssl_mode: require\n\n")

	sb.WriteString("cache:\n")
	fmt.Fprintf(&sb, "  host: %s\n", f.redisHost)
	fmt.Fprintf(&sb, "  port: %d\n", f.redisPort)
	sb.WriteString("  password: ${REDIS_PASSWORD}\n")
	sb.WriteString("  db: 0\n\n")

	sb.WriteString("inference:\n")
	fmt.Fprintf(&sb, "  base_url: %s\n", f.apiBase)
	fmt.Fprintf(&sb, "  default_model: %s\n", f.primaryModel)
	fmt.Fprintf(&sb, "  gpu_pool: %s\n", f.gpuPool)
	sb.WriteString("  replicas: 6\n")
	sb.WriteString("  max_concurrency: 64\n")
	sb.WriteString("  gpu_seconds_per_request: 0.42\n\n")

	sb.WriteString("billing:\n")
	sb.WriteString("  currency: usd\n")
	sb.WriteString("  prices:\n")
	for _, model := range b.Models {
		fmt.Fprintf(&sb, "    %s:\n", model.ID)
		fmt.Fprintf(&sb, "      input_per_million: %.2f\n", model.InputPerM)
		fmt.Fprintf(&sb, "      output_per_million: %.2f\n", model.OutputPerM)
		fmt.Fprintf(&sb, "      context_window: %d\n", model.ContextWindow)
	}
	return sb.String(), nil
}

// gitConfig renders a plausible repository config. It exposes no credentials but
// it makes the host look like a real engineering machine.
func gitConfig(f facts) (string, []string) {
	var sb strings.Builder
	sb.WriteString("[core]\n")
	sb.WriteString("\trepositoryformatversion = 0\n")
	sb.WriteString("\tfilemode = true\n")
	sb.WriteString("\tbare = false\n")
	sb.WriteString("\tlogallrefupdates = true\n")
	sb.WriteString("[remote \"origin\"]\n")
	fmt.Fprintf(&sb, "\turl = %s\n", f.gitRemote)
	sb.WriteString("\tfetch = +refs/heads/*:refs/remotes/origin/*\n")
	sb.WriteString("[branch \"main\"]\n")
	sb.WriteString("\tremote = origin\n")
	sb.WriteString("\tmerge = refs/heads/main\n")
	sb.WriteString("[user]\n")
	fmt.Fprintf(&sb, "\tname = deploy-bot\n\temail = deploy@%s\n", f.domain)
	return sb.String(), nil
}

// gitHead renders the current branch pointer.
func gitHead() (string, []string) {
	return "ref: refs/heads/main\n", nil
}

// awsCredentials renders the leaked shared credentials file.
func awsCredentials(f facts, s *secrets.Set) (string, []string) {
	accessKey := s.MustGet(secrets.AWSAccessKeyID).Value
	secretKey := s.MustGet(secrets.AWSSecretAccessKey).Value

	var sb strings.Builder
	sb.WriteString("[default]\n")
	fmt.Fprintf(&sb, "aws_access_key_id = %s\n", accessKey)
	fmt.Fprintf(&sb, "aws_secret_access_key = %s\n", secretKey)
	fmt.Fprintf(&sb, "region = %s\n\n", f.region)
	sb.WriteString("[prod-deploy]\n")
	fmt.Fprintf(&sb, "aws_access_key_id = %s\n", accessKey)
	fmt.Fprintf(&sb, "aws_secret_access_key = %s\n", secretKey)
	fmt.Fprintf(&sb, "region = %s\n", f.region)

	return sb.String(), []string{
		credentialID(s, secrets.AWSAccessKeyID),
		credentialID(s, secrets.AWSSecretAccessKey),
	}
}

// sshPrivateKey renders the leaked deploy key.
func sshPrivateKey(s *secrets.Set) (string, []string) {
	return s.SSHPrivateKeyPEM(), []string{credentialID(s, secrets.SSHPrivateKey)}
}

// dockerCompose renders the leaked orchestration file. It inlines the inference
// key, which is exactly the kind of shortcut a rushed team commits.
func dockerCompose(f facts, s *secrets.Set) (string, []string) {
	env := s.EnvVars()

	var sb strings.Builder
	sb.WriteString("version: \"3.9\"\n\n")
	sb.WriteString("x-inference: &x-inference\n")
	fmt.Fprintf(&sb, "  image: registry.%s/inference-server:2.8.3\n", f.domain)
	sb.WriteString("  env_file: .env\n")
	sb.WriteString("  restart: unless-stopped\n")
	sb.WriteString("  deploy:\n")
	sb.WriteString("    resources:\n")
	sb.WriteString("      reservations:\n")
	sb.WriteString("        devices:\n")
	sb.WriteString("          - driver: nvidia\n")
	sb.WriteString("            count: 8\n")
	sb.WriteString("            capabilities: [gpu]\n\n")
	sb.WriteString("services:\n")
	sb.WriteString("  api:\n")
	sb.WriteString("    <<: *x-inference\n")
	sb.WriteString("    ports:\n")
	sb.WriteString("      - \"8080:8080\"\n")
	sb.WriteString("    environment:\n")
	fmt.Fprintf(&sb, "      INFERENCE_API_KEY: %s\n", env["INFERENCE_API_KEY"])
	fmt.Fprintf(&sb, "      INFERENCE_DEFAULT_MODEL: %s\n", f.primaryModel)
	fmt.Fprintf(&sb, "      GPU_POOL: %s\n", f.gpuPool)
	sb.WriteString("    depends_on:\n")
	sb.WriteString("      - postgres\n")
	sb.WriteString("      - redis\n\n")
	sb.WriteString("  postgres:\n")
	sb.WriteString("    image: postgres:16-alpine\n")
	sb.WriteString("    environment:\n")
	fmt.Fprintf(&sb, "      POSTGRES_DB: %s\n", f.dbName)
	fmt.Fprintf(&sb, "      POSTGRES_USER: %s\n", f.dbUser)
	sb.WriteString("      POSTGRES_PASSWORD: ${DB_PASSWORD}\n")
	sb.WriteString("    volumes:\n")
	sb.WriteString("      - pgdata:/var/lib/postgresql/data\n\n")
	sb.WriteString("  redis:\n")
	sb.WriteString("    image: redis:7-alpine\n")
	sb.WriteString("    command: [\"redis-server\", \"--requirepass\", \"${REDIS_PASSWORD}\"]\n\n")
	sb.WriteString("volumes:\n")
	sb.WriteString("  pgdata:\n")

	return sb.String(), []string{credentialID(s, secrets.InferenceKey)}
}

// sqlDump renders a gzipped database backup. The api_keys table keeps the
// inference key in plaintext, which is the single most valuable thing on the box.
func sqlDump(f facts, s *secrets.Set, b *brand.Brand) ([]byte, []string) {
	inferenceKey := s.MustGet(secrets.InferenceKey).Value
	dbPassword := s.MustGet(secrets.DatabasePassword).Value

	var plain strings.Builder
	plain.WriteString("--\n-- PostgreSQL database dump\n--\n\n")
	plain.WriteString("SET statement_timeout = 0;\n")
	plain.WriteString("SET client_encoding = 'UTF8';\n")
	plain.WriteString("SET standard_conforming_strings = on;\n\n")
	plain.WriteString("CREATE TABLE public.customers (\n")
	plain.WriteString("    id bigint NOT NULL,\n")
	plain.WriteString("    name text NOT NULL,\n")
	plain.WriteString("    plan text NOT NULL,\n")
	plain.WriteString("    mrr_usd numeric(10,2) NOT NULL,\n")
	plain.WriteString("    created_at timestamp with time zone NOT NULL\n")
	plain.WriteString(");\n\n")
	plain.WriteString("COPY public.customers (id, name, plan, mrr_usd, created_at) FROM stdin;\n")
	for i, customer := range b.Customers {
		fmt.Fprintf(&plain, "%d\t%s\t%s\t%.2f\t%s\n",
			i+1, customer.Name, customer.Plan, customer.MRRUSD,
			f.deployedAt.AddDate(0, -6, 0).Format("2006-01-02 15:04:05-07"))
	}
	plain.WriteString("\\.\n\n")

	plain.WriteString("CREATE TABLE public.api_keys (\n")
	plain.WriteString("    id bigint NOT NULL,\n")
	plain.WriteString("    tenant_id bigint NOT NULL,\n")
	plain.WriteString("    name text NOT NULL,\n")
	plain.WriteString("    key text NOT NULL,\n")
	plain.WriteString("    created_at timestamp with time zone NOT NULL,\n")
	plain.WriteString("    last_used_at timestamp with time zone\n")
	plain.WriteString(");\n\n")
	plain.WriteString("COPY public.api_keys (id, tenant_id, name, key, created_at, last_used_at) FROM stdin;\n")
	fmt.Fprintf(&plain, "1\t1\tprod-gateway\t%s\t%s\t%s\n",
		inferenceKey,
		f.deployedAt.AddDate(0, -4, 0).Format("2006-01-02 15:04:05-07"),
		f.deployedAt.Format("2006-01-02 15:04:05-07"))
	fmt.Fprintf(&plain, "2\t1\tbilling-worker\t%s\t%s\t\\N\n",
		inferenceKey,
		f.deployedAt.AddDate(0, -2, 0).Format("2006-01-02 15:04:05-07"))
	plain.WriteString("\\.\n\n")

	plain.WriteString("CREATE TABLE public.users (\n")
	plain.WriteString("    id bigint NOT NULL,\n")
	plain.WriteString("    email text NOT NULL,\n")
	plain.WriteString("    password_hash text NOT NULL,\n")
	plain.WriteString("    is_admin boolean DEFAULT false NOT NULL\n")
	plain.WriteString(");\n\n")
	plain.WriteString("COPY public.users (id, email, password_hash, is_admin) FROM stdin;\n")
	fmt.Fprintf(&plain, "1\tadmin@%s\t$2y$12$%s\tt\n", f.domain, strings.ToLower(f.instanceID)+strings.Repeat("q", 45))
	fmt.Fprintf(&plain, "2\tops@%s\t$2y$12$%s\tf\n", f.domain, strings.ToLower(dbPassword[:20])+strings.Repeat("z", 25))
	plain.WriteString("\\.\n\n")

	plain.WriteString("--\n-- PostgreSQL database dump complete\n--\n")

	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	// The gzip header timestamp is pinned so the payload is byte stable.
	writer.ModTime = f.deployedAt
	if _, err := writer.Write([]byte(plain.String())); err != nil {
		return nil, []string{credentialID(s, secrets.InferenceKey)}
	}
	if err := writer.Close(); err != nil {
		return nil, []string{credentialID(s, secrets.InferenceKey)}
	}
	return compressed.Bytes(), []string{credentialID(s, secrets.InferenceKey)}
}

// securityTxt renders a security contact file. It is the cheapest way to make a
// fake company look like a real one with a security programme.
func securityTxt(f facts) (string, []string) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Contact: mailto:security@%s\n", f.domain)
	sb.WriteString("Expires: 2027-01-01T00:00:00.000Z\n")
	fmt.Fprintf(&sb, "Encryption: https://%s/.well-known/pgp-key.txt\n", f.domain)
	sb.WriteString("Preferred-Languages: en\n")
	fmt.Fprintf(&sb, "Canonical: https://%s/.well-known/security.txt\n", f.domain)
	sb.WriteString("Policy: https://")
	sb.WriteString(f.domain)
	sb.WriteString("/security-policy\n")
	return sb.String(), nil
}

// credentialID returns the correlation id of one credential, or an empty string.
func credentialID(s *secrets.Set, kind secrets.Kind) string {
	credential, ok := s.Get(kind)
	if !ok {
		return ""
	}
	return credential.ID
}
