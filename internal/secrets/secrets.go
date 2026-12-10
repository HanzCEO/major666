// Package secrets generates the credential set the honeypot leaks.
//
// The point of the honeypot is not to collect an IP address. It is to hand an
// attacker a working looking key to a GPU inference company, let them build a
// resale business on top of it, and then make every stolen key worthless. For
// that story to survive contact with a careful attacker, the credentials have to
// behave like real ones: correct prefixes, correct shapes, consistent with every
// other file on the box, and stable across a restart so a key stolen yesterday
// still works today.
//
// Every credential carries a short correlation id. The id appears inside the
// value wherever the real format leaves room for it, and the Set can always
// resolve an observed value back to its credential. That resolution is what
// produces the attribution chain in the evidence log: a Bearer token in a later
// request points back at the leak path that exposed it.
package secrets

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"major666/internal/core/options"
)

// Kind identifies one credential.
type Kind string

// The credential kinds the honeypot fabricates.
const (
	AppKey             Kind = "app_key"
	DatabasePassword   Kind = "database_password"
	RedisPassword      Kind = "redis_password"
	JWTSecret          Kind = "jwt_secret"
	InferenceKey       Kind = "inference_api_key"
	StripeLiveKey      Kind = "stripe_live_key"
	AWSAccessKeyID     Kind = "aws_access_key_id"
	AWSSecretAccessKey Kind = "aws_secret_access_key"
	HuggingFaceToken   Kind = "huggingface_token"
	SendGridKey        Kind = "sendgrid_key"
	SlackWebhook       Kind = "slack_webhook"
	SSHPrivateKey      Kind = "ssh_private_key"
)

// meta describes how a credential is presented in the leaked files.
type meta struct {
	kind   Kind
	envVar string
}

// table is the generation order. It is fixed, and it must stay fixed, because
// the bytes each credential consumes from the deterministic stream are decided
// by this order.
var table = []meta{
	{AppKey, "APP_KEY"},
	{DatabasePassword, "DB_PASSWORD"},
	{RedisPassword, "REDIS_PASSWORD"},
	{JWTSecret, "JWT_SECRET"},
	{InferenceKey, "INFERENCE_API_KEY"},
	{StripeLiveKey, "STRIPE_KEY"},
	{AWSAccessKeyID, "AWS_ACCESS_KEY_ID"},
	{AWSSecretAccessKey, "AWS_SECRET_ACCESS_KEY"},
	{HuggingFaceToken, "HUGGINGFACE_TOKEN"},
	{SendGridKey, "SENDGRID_API_KEY"},
	{SlackWebhook, "SLACK_WEBHOOK"},
	{SSHPrivateKey, "SSH_PRIVATE_KEY"},
}

// Kinds returns every credential kind in generation order.
func Kinds() []Kind {
	out := make([]Kind, len(table))
	for i, entry := range table {
		out[i] = entry.kind
	}
	return out
}

// Credential is one generated secret.
type Credential struct {
	Kind   Kind   `json:"kind"`
	ID     string `json:"id"`
	Value  string `json:"value"`
	EnvVar string `json:"env_var"`
}

// Set is the complete credential set for one honeypot instance.
type Set struct {
	instanceID string
	createdAt  time.Time
	byKind     map[Kind]Credential
	byValue    map[string]Kind
	rsaKey     *rsa.PrivateKey
}

// state is what a SeedSource persists. It holds the seed plus the one artefact
// that is expensive to regenerate, so a restart reproduces the same credentials
// without paying for another RSA key generation.
type state struct {
	Version    int       `json:"version"`
	Seed       string    `json:"seed"`
	InstanceID string    `json:"instance_id"`
	RSAKeyPEM  string    `json:"rsa_key_pem"`
	CreatedAt  time.Time `json:"created_at"`
}

const stateVersion = 1

// valid reports whether a loaded state is usable.
func (s state) valid() bool {
	if s.Version != stateVersion {
		return false
	}
	if s.Seed == "" || s.RSAKeyPEM == "" {
		return false
	}
	if _, err := hex.DecodeString(s.Seed); err != nil {
		return false
	}
	return true
}

// Generate builds the credential set for one instance.
//
// With a SeedSource and without the ephemeral toggle the set is stable across
// restarts, which is what makes a stolen key keep working long enough for the
// attacker to build something on it. With the ephemeral toggle every boot
// produces a fresh set.
func Generate(opts options.Options) (*Set, error) {
	clock := opts.Clock()

	st, loaded, err := loadState(opts)
	if err != nil {
		return nil, err
	}

	seed, err := hex.DecodeString(st.Seed)
	if err != nil {
		return nil, fmt.Errorf("secrets: decode seed: %w", err)
	}

	// Three independent streams, one per purpose.
	//
	// The separation is load bearing rather than tidiness. If the instance id
	// drew from the same stream as the credential ids, then generating it on the
	// first boot and reusing it on every later boot would shift every subsequent
	// read by eight bytes, and the whole credential set would change across a
	// restart. A stolen key would stop working, which is the opposite of what the
	// honeypot wants. Giving each purpose its own stream makes every byte position
	// independent of load state.
	instanceStream := newStream(seed, "instance")
	idStream := newStream(seed, "ids")
	keyStream := newStream(seed, "rsa")

	if st.InstanceID == "" {
		st.InstanceID = strings.ToUpper(hex.EncodeToString(instanceStream.nextBytes(8)))
	}

	ids := make(map[Kind]string, len(table))
	for _, entry := range table {
		ids[entry.kind] = strings.ToUpper(hex.EncodeToString(idStream.nextBytes(4)))
	}

	var rsaKey *rsa.PrivateKey
	if loaded {
		block, _ := pem.Decode([]byte(st.RSAKeyPEM))
		if block != nil {
			parsed, parseErr := x509.ParsePKCS1PrivateKey(block.Bytes)
			if parseErr == nil {
				rsaKey = parsed
			}
		}
	}
	if rsaKey == nil {
		generated, genErr := rsa.GenerateKey(keyStream, 2048)
		if genErr != nil {
			return nil, fmt.Errorf("secrets: generate ssh key: %w", genErr)
		}
		rsaKey = generated
		encoded, encodeErr := encodeRSAKeyPEM(generated, ids[SSHPrivateKey])
		if encodeErr != nil {
			return nil, encodeErr
		}
		st.RSAKeyPEM = encoded
		st.Version = stateVersion
		if st.CreatedAt.IsZero() {
			st.CreatedAt = clock().UTC()
		}
		// Persist immediately so the next boot reuses this key instead of
		// paying for another prime search.
		if !opts.EphemeralSecrets && opts.SeedSource != nil {
			if err := saveState(opts.SeedSource, st); err != nil {
				return nil, err
			}
		}
	}

	set := &Set{
		instanceID: st.InstanceID,
		createdAt:  st.CreatedAt,
		byKind:     make(map[Kind]Credential, len(table)),
		byValue:    make(map[string]Kind, len(table)),
		rsaKey:     rsaKey,
	}
	if set.createdAt.IsZero() {
		set.createdAt = clock().UTC()
	}

	for _, entry := range table {
		value, genErr := buildValue(entry.kind, ids[entry.kind], idStream)
		if genErr != nil {
			return nil, genErr
		}
		if entry.kind == SSHPrivateKey {
			pemText, pemErr := encodeRSAKeyPEM(rsaKey, ids[SSHPrivateKey])
			if pemErr != nil {
				return nil, pemErr
			}
			value = pemText
		}
		set.byKind[entry.kind] = Credential{
			Kind:   entry.kind,
			ID:     ids[entry.kind],
			Value:  value,
			EnvVar: entry.envVar,
		}
		set.byValue[value] = entry.kind
	}

	return set, nil
}

// loadState returns the persisted state when it is usable, otherwise it builds a
// fresh one from entropy.
func loadState(opts options.Options) (state, bool, error) {
	if !opts.EphemeralSecrets && opts.SeedSource != nil {
		data, err := opts.SeedSource.Load()
		if err == nil && len(data) > 0 {
			var candidate state
			if json.Unmarshal(data, &candidate) == nil && candidate.valid() {
				return candidate, true, nil
			}
		}
	}

	seed := make([]byte, 32)
	if _, err := io.ReadFull(opts.EntropyReader(), seed); err != nil {
		return state{}, false, fmt.Errorf("secrets: read entropy: %w", err)
	}

	fresh := state{
		Version:   stateVersion,
		Seed:      hex.EncodeToString(seed),
		CreatedAt: opts.Clock()().UTC(),
	}
	return fresh, false, nil
}

// saveState writes the state blob, wrapping failures so the caller can tell a
// persistence problem from a generation problem.
func saveState(source options.SeedSource, st state) error {
	encoded, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("secrets: encode state: %w", err)
	}
	if err := source.Save(encoded); err != nil {
		return fmt.Errorf("secrets: save state: %w", err)
	}
	return nil
}

// buildValue produces one credential in the shape the real world uses.
func buildValue(kind Kind, id string, s *stream) (string, error) {
	switch kind {
	case AppKey:
		return "base64:" + base64.StdEncoding.EncodeToString(s.nextBytes(32)), nil

	case DatabasePassword:
		return randomString(s, 40), nil

	case RedisPassword:
		return randomString(s, 32), nil

	case JWTSecret:
		return strings.ToUpper(hex.EncodeToString(s.nextBytes(32))), nil

	case InferenceKey:
		return "ksk_live_" + id + "_" + randomString(s, 32), nil

	case StripeLiveKey:
		return "sk_live_" + id + randomString(s, 24), nil

	case AWSAccessKeyID:
		// AWS access key ids are AKIA followed by sixteen upper case characters.
		// The correlation id occupies the first eight of them.
		return "AKIA" + id + upperString(s, 8), nil

	case AWSSecretAccessKey:
		return base64.RawStdEncoding.EncodeToString(s.nextBytes(30)), nil

	case HuggingFaceToken:
		return "hf_" + id + lowerString(s, 30), nil

	case SendGridKey:
		return "SG." + id + "." + base64.RawURLEncoding.EncodeToString(s.nextBytes(16)), nil

	case SlackWebhook:
		return fmt.Sprintf("https://hooks.slack.com/services/T%s/B%s/%s",
			id, upperString(s, 8), randomString(s, 24)), nil

	case SSHPrivateKey:
		// The value is filled in after construction because it needs the parsed
		// key rather than stream bytes.
		return "", nil
	}
	return "", fmt.Errorf("secrets: unknown credential kind %q", kind)
}

// encodeRSAKeyPEM serialises a private key as PKCS1 PEM and stamps the
// correlation id into a PEM header. PEM headers are part of the format, so the
// key still parses, and the id is readable straight from the file an attacker
// stole.
func encodeRSAKeyPEM(key *rsa.PrivateKey, id string) (string, error) {
	if key == nil {
		return "", fmt.Errorf("secrets: no key to encode")
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	block := &pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Key-Id": id},
		Bytes:   der,
	}
	return string(pem.EncodeToMemory(block)), nil
}

// InstanceID returns the short id of this honeypot instance.
func (s *Set) InstanceID() string {
	if s == nil {
		return ""
	}
	return s.instanceID
}

// CreatedAt returns when the credential set was first generated.
func (s *Set) CreatedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.createdAt
}

// Get returns one credential.
func (s *Set) Get(kind Kind) (Credential, bool) {
	if s == nil {
		return Credential{}, false
	}
	credential, ok := s.byKind[kind]
	return credential, ok
}

// MustGet returns one credential or an empty value. It exists so content
// builders do not have to thread errors through every line of a template.
func (s *Set) MustGet(kind Kind) Credential {
	credential, _ := s.Get(kind)
	return credential
}

// All returns every credential in generation order.
func (s *Set) All() []Credential {
	if s == nil {
		return nil
	}
	out := make([]Credential, 0, len(s.byKind))
	for _, entry := range table {
		if credential, ok := s.byKind[entry.kind]; ok {
			out = append(out, credential)
		}
	}
	return out
}

// IDFor resolves an observed value back to its correlation id. This is the
// attribution primitive: a stolen key presented in a later request points back
// at the credential that leaked it.
func (s *Set) IDFor(value string) (string, bool) {
	if s == nil {
		return "", false
	}
	kind, ok := s.byValue[value]
	if !ok {
		return "", false
	}
	credential, ok := s.byKind[kind]
	if !ok {
		return "", false
	}
	return credential.ID, true
}

// KindFor resolves an observed value back to the credential that produced it.
func (s *Set) KindFor(value string) (Kind, bool) {
	if s == nil {
		return "", false
	}
	kind, ok := s.byValue[value]
	return kind, ok
}

// RSAKey returns the generated SSH key.
func (s *Set) RSAKey() *rsa.PrivateKey {
	if s == nil {
		return nil
	}
	return s.rsaKey
}

// SSHPrivateKeyPEM returns the PEM encoded SSH private key, correlation id
// header included.
func (s *Set) SSHPrivateKeyPEM() string {
	if s == nil || s.rsaKey == nil {
		return ""
	}
	credential, ok := s.byKind[SSHPrivateKey]
	if !ok {
		return ""
	}
	encoded, err := encodeRSAKeyPEM(s.rsaKey, credential.ID)
	if err != nil {
		return ""
	}
	return encoded
}

// EnvVars returns the credentials keyed by the environment variable name they
// appear under in the leaked .env file.
func (s *Set) EnvVars() map[string]string {
	out := make(map[string]string, len(table))
	for _, credential := range s.All() {
		if credential.Kind == SSHPrivateKey {
			continue
		}
		out[credential.EnvVar] = credential.Value
	}
	return out
}

// SortedKinds returns the kinds in a stable order for reporting.
func SortedKinds() []Kind {
	out := Kinds()
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

const (
	lowerAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	mixedAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	upperAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// randomString draws n characters from a mixed alphabet.
func randomString(s *stream, n int) string { return drawString(s, n, mixedAlphabet) }

// lowerString draws n characters from a lower case alphabet.
func lowerString(s *stream, n int) string { return drawString(s, n, lowerAlphabet) }

// upperString draws n characters from an upper case alphabet.
func upperString(s *stream, n int) string { return drawString(s, n, upperAlphabet) }

// drawString maps stream bytes onto alphabet. The tiny modulo bias is
// irrelevant for fabricated secrets.
func drawString(s *stream, n int, alphabet string) string {
	raw := s.nextBytes(n)
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(out)
}

// MemorySeedSource is an in memory SeedSource. It is useful for tests and for
// embedders that already persist state somewhere else.
type MemorySeedSource struct {
	mu   sync.Mutex
	data []byte
}

// NewMemorySeedSource returns an empty in memory source.
func NewMemorySeedSource() *MemorySeedSource { return &MemorySeedSource{} }

// Load returns the stored blob.
func (m *MemorySeedSource) Load() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.data == nil {
		return nil, nil
	}
	out := make([]byte, len(m.data))
	copy(out, m.data)
	return out, nil
}

// Save replaces the stored blob.
func (m *MemorySeedSource) Save(data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]byte, len(data))
	copy(out, data)
	m.data = out
	return nil
}

// NewMemorySeedSourceFrom returns a source preloaded with a blob, which lets a
// test assert on stability without writing to disk.
func NewMemorySeedSourceFrom(data []byte) *MemorySeedSource {
	source := NewMemorySeedSource()
	_ = source.Save(data)
	return source
}

// EntropySeedSource returns a SeedSource that never persists, so every boot
// generates a fresh set. It mirrors the ephemeral toggle for callers that prefer
// to express the choice structurally.
func EntropySeedSource() options.SeedSource { return noStore{} }

type noStore struct{}

func (noStore) Load() ([]byte, error) { return nil, nil }
func (noStore) Save([]byte) error     { return nil }

// Scan returns the correlation ids of every credential whose value appears in
// text. It is how the evidence layer attributes a secret found in a request body
// or a query string, and how the report reconstructs which leak path exposed it.
func (s *Set) Scan(text string) []string {
	if s == nil || text == "" {
		return nil
	}
	var out []string
	for _, entry := range table {
		credential, ok := s.byKind[entry.kind]
		if !ok || credential.Value == "" {
			continue
		}
		if strings.Contains(text, credential.Value) {
			out = append(out, credential.ID)
		}
	}
	return out
}
