package secrets_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"major666/internal/core/options"
	"major666/internal/secrets"
)

func mustGenerate(t *testing.T, opts options.Options) *secrets.Set {
	t.Helper()
	set, err := secrets.Generate(opts)
	if err != nil {
		t.Fatalf("Generate returned an error: %v", err)
	}
	return set
}

func TestGenerateProducesEveryKind(t *testing.T) {
	set := mustGenerate(t, options.DefaultOptions())

	all := set.All()
	if len(all) != len(secrets.Kinds()) {
		t.Fatalf("All returned %d credentials, want %d", len(all), len(secrets.Kinds()))
	}

	seen := map[secrets.Kind]bool{}
	for _, credential := range all {
		if credential.ID == "" {
			t.Fatalf("%s has no correlation id", credential.Kind)
		}
		if len(credential.ID) != 8 {
			t.Fatalf("%s id %q is not eight characters", credential.Kind, credential.ID)
		}
		if credential.Value == "" {
			t.Fatalf("%s has no value", credential.Kind)
		}
		if credential.EnvVar == "" {
			t.Fatalf("%s has no environment variable name", credential.Kind)
		}
		if seen[credential.Kind] {
			t.Fatalf("%s appeared twice", credential.Kind)
		}
		seen[credential.Kind] = true
	}

	for _, kind := range secrets.Kinds() {
		if !seen[kind] {
			t.Fatalf("%s was never generated", kind)
		}
	}
}

func TestCredentialShapes(t *testing.T) {
	set := mustGenerate(t, options.DefaultOptions())

	// A base64 payload that must decode to exactly 32 bytes.
	appKey := set.MustGet(secrets.AppKey).Value
	if !strings.HasPrefix(appKey, "base64:") {
		t.Fatalf("app key %q is missing the base64 prefix", appKey)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(appKey, "base64:"))
	if err != nil {
		t.Fatalf("app key payload is not valid base64: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("app key decodes to %d bytes, want 32", len(decoded))
	}

	cases := []struct {
		kind   secrets.Kind
		prefix string
		length int
	}{
		{secrets.DatabasePassword, "", 40},
		{secrets.RedisPassword, "", 32},
		{secrets.JWTSecret, "", 64},
		{secrets.AWSAccessKeyID, "AKIA", 20},
		{secrets.AWSSecretAccessKey, "", 40},
	}
	for _, tc := range cases {
		value := set.MustGet(tc.kind).Value
		if tc.prefix != "" && !strings.HasPrefix(value, tc.prefix) {
			t.Fatalf("%s = %q, want prefix %q", tc.kind, value, tc.prefix)
		}
		if len(value) != tc.length {
			t.Fatalf("%s has length %d, want %d", tc.kind, len(value), tc.length)
		}
	}

	inference := set.MustGet(secrets.InferenceKey)
	if !strings.HasPrefix(inference.Value, "ksk_live_"+inference.ID+"_") {
		t.Fatalf("inference key %q does not carry its id", inference.Value)
	}

	if got := set.MustGet(secrets.StripeLiveKey).Value; !strings.HasPrefix(got, "sk_live_") {
		t.Fatalf("stripe key %q is missing the live prefix", got)
	}
	if got := set.MustGet(secrets.HuggingFaceToken).Value; !strings.HasPrefix(got, "hf_") {
		t.Fatalf("huggingface token %q is missing the hf_ prefix", got)
	}
	if got := set.MustGet(secrets.SendGridKey).Value; !strings.HasPrefix(got, "SG.") {
		t.Fatalf("sendgrid key %q is missing the SG. prefix", got)
	}
	if got := set.MustGet(secrets.SlackWebhook).Value; !strings.HasPrefix(got, "https://hooks.slack.com/services/T") {
		t.Fatalf("slack webhook %q is not a webhook url", got)
	}
	if got := set.MustGet(secrets.AWSAccessKeyID).Value; !strings.HasPrefix(got, "AKIA") {
		t.Fatalf("aws access key id %q is missing the AKIA prefix", got)
	}
}

// TestEveryCredentialIsAttributableFromItsValue is the attribution guarantee.
// Given a value an attacker presented, the set must name the credential that
// produced it, so the evidence log can point at the leak path.
func TestEveryCredentialIsAttributableFromItsValue(t *testing.T) {
	set := mustGenerate(t, options.DefaultOptions())

	for _, credential := range set.All() {
		id, ok := set.IDFor(credential.Value)
		if !ok {
			t.Fatalf("%s value cannot be resolved back to a credential", credential.Kind)
		}
		if id != credential.ID {
			t.Fatalf("%s resolved to id %q, want %q", credential.Kind, id, credential.ID)
		}
		kind, ok := set.KindFor(credential.Value)
		if !ok || kind != credential.Kind {
			t.Fatalf("%s resolved to kind %q, %v", credential.Kind, kind, ok)
		}
	}

	if _, ok := set.IDFor("ksk_live_notarealkey_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); ok {
		t.Fatal("an unknown value resolved to a credential")
	}
}

// TestEmbeddedCorrelationIDWhereFormatAllows covers the kinds whose real world
// format has room for the id, so a human reading a log can spot the link without
// consulting the registry.
func TestEmbeddedCorrelationIDWhereFormatAllows(t *testing.T) {
	set := mustGenerate(t, options.DefaultOptions())

	embedded := []secrets.Kind{
		secrets.InferenceKey,
		secrets.StripeLiveKey,
		secrets.AWSAccessKeyID,
		secrets.HuggingFaceToken,
		secrets.SendGridKey,
		secrets.SlackWebhook,
		secrets.SSHPrivateKey,
	}
	for _, kind := range embedded {
		credential := set.MustGet(kind)
		if !strings.Contains(credential.Value, credential.ID) {
			t.Fatalf("%s value %q does not contain its id %q", kind, credential.Value, credential.ID)
		}
	}
}

func TestRSAKeyParsesAndSigns(t *testing.T) {
	set := mustGenerate(t, options.DefaultOptions())
	credential := set.MustGet(secrets.SSHPrivateKey)

	if !strings.Contains(credential.Value, "BEGIN RSA PRIVATE KEY") {
		t.Fatalf("ssh key is not a PEM RSA private key:\n%s", credential.Value)
	}

	block, rest := pem.Decode([]byte(credential.Value))
	if block == nil {
		t.Fatal("pem.Decode could not find a block")
	}
	if block.Type != "RSA PRIVATE KEY" {
		t.Fatalf("pem block type = %q, want RSA PRIVATE KEY", block.Type)
	}
	if got := block.Headers["Key-Id"]; got != credential.ID {
		t.Fatalf("pem header Key-Id = %q, want %q", got, credential.ID)
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		t.Fatalf("unexpected trailing data after the pem block: %q", string(rest))
	}

	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS1PrivateKey failed: %v", err)
	}
	if bits := key.N.BitLen(); bits != 2048 {
		t.Fatalf("key is %d bits, want 2048", bits)
	}

	public, ok := key.Public().(*rsa.PublicKey)
	if !ok {
		t.Fatal("public half is not an RSA public key")
	}
	if public.N.Cmp(key.N) != 0 {
		t.Fatal("public modulus does not match the private modulus")
	}

	digest := sha256.Sum256([]byte("kestrel"))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("the key pair does not verify its own signature: %v", err)
	}

	if set.SSHPrivateKeyPEM() == "" {
		t.Fatal("SSHPrivateKeyPEM returned nothing")
	}
}

func TestSeedStabilityAcrossTwoLoads(t *testing.T) {
	sourceA := secrets.NewMemorySeedSource()
	optsA := options.DefaultOptions()
	optsA.SeedSource = sourceA
	first := mustGenerate(t, optsA)

	blob, err := sourceA.Load()
	if err != nil {
		t.Fatalf("Load returned an error: %v", err)
	}
	if len(blob) == 0 {
		t.Fatal("the seed source stored nothing")
	}

	optsB := options.DefaultOptions()
	optsB.SeedSource = secrets.NewMemorySeedSourceFrom(blob)
	second := mustGenerate(t, optsB)

	if first.InstanceID() != second.InstanceID() {
		t.Fatalf("instance id changed: %q then %q", first.InstanceID(), second.InstanceID())
	}

	firstAll := first.All()
	secondAll := second.All()
	if len(firstAll) != len(secondAll) {
		t.Fatalf("credential count changed: %d then %d", len(firstAll), len(secondAll))
	}
	for i := range firstAll {
		if firstAll[i].Kind != secondAll[i].Kind {
			t.Fatalf("credential %d changed kind: %q then %q", i, firstAll[i].Kind, secondAll[i].Kind)
		}
		if firstAll[i].Value != secondAll[i].Value {
			t.Fatalf("%s value changed across a reload", firstAll[i].Kind)
		}
		if firstAll[i].ID != secondAll[i].ID {
			t.Fatalf("%s id changed across a reload", firstAll[i].Kind)
		}
	}
}

func TestEphemeralSecretsDiffer(t *testing.T) {
	source := secrets.NewMemorySeedSource()
	opts := options.DefaultOptions()
	opts.SeedSource = source
	first := mustGenerate(t, opts)

	optsEphemeral := options.DefaultOptions()
	optsEphemeral.SeedSource = source
	optsEphemeral.EphemeralSecrets = true
	second := mustGenerate(t, optsEphemeral)

	if first.MustGet(secrets.InferenceKey).Value == second.MustGet(secrets.InferenceKey).Value {
		t.Fatal("the ephemeral toggle did not rotate the credentials")
	}
	if first.InstanceID() == second.InstanceID() {
		t.Fatal("the ephemeral toggle did not rotate the instance id")
	}
}

func TestGenerateWithoutSeedSource(t *testing.T) {
	first := mustGenerate(t, options.DefaultOptions())
	second := mustGenerate(t, options.DefaultOptions())

	if first.MustGet(secrets.InferenceKey).Value == second.MustGet(secrets.InferenceKey).Value {
		t.Fatal("two instances with no seed source produced the same key")
	}
}

func TestEnvVarsExcludeTheSSHKey(t *testing.T) {
	set := mustGenerate(t, options.DefaultOptions())
	env := set.EnvVars()

	if _, ok := env["SSH_PRIVATE_KEY"]; ok {
		t.Fatal("the ssh key should not appear as an environment variable")
	}
	for _, kind := range secrets.Kinds() {
		if kind == secrets.SSHPrivateKey {
			continue
		}
		credential := set.MustGet(kind)
		if env[credential.EnvVar] != credential.Value {
			t.Fatalf("%s is missing from EnvVars", credential.EnvVar)
		}
	}
}

func TestSeedSourceIgnoringState(t *testing.T) {
	// A source that always reports an empty blob forces a fresh set every time,
	// which is the same behaviour as the ephemeral toggle.
	opts := options.DefaultOptions()
	opts.SeedSource = secrets.EntropySeedSource()
	first := mustGenerate(t, opts)
	second := mustGenerate(t, opts)
	if first.InstanceID() == second.InstanceID() {
		t.Fatal("EntropySeedSource produced a stable instance id")
	}
}

func TestNilSetIsSafe(t *testing.T) {
	var set *secrets.Set
	if got := set.InstanceID(); got != "" {
		t.Fatalf("nil InstanceID = %q", got)
	}
	if _, ok := set.Get(secrets.AppKey); ok {
		t.Fatal("nil Get reported a hit")
	}
	if got := set.All(); got != nil {
		t.Fatalf("nil All = %v", got)
	}
	if _, ok := set.IDFor("x"); ok {
		t.Fatal("nil IDFor reported a hit")
	}
	if got := set.RSAKey(); got != nil {
		t.Fatalf("nil RSAKey = %v", got)
	}
	if got := set.SSHPrivateKeyPEM(); got != "" {
		t.Fatalf("nil SSHPrivateKeyPEM = %q", got)
	}
}

func TestSortedKindsIsStable(t *testing.T) {
	first := secrets.SortedKinds()
	second := secrets.SortedKinds()
	if len(first) != len(second) {
		t.Fatal("SortedKinds returned different lengths")
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("SortedKinds is not stable at %d", i)
		}
		if i > 0 && first[i-1] > first[i] {
			t.Fatalf("SortedKinds is not sorted at %d", i)
		}
	}
}
