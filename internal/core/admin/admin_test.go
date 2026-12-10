package admin_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"major666/internal/brand"
	"major666/internal/core/admin"
	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
	"major666/internal/core/jwt"
	"major666/internal/core/options"
	"major666/internal/core/router"
	"major666/internal/core/tarpit"
	"major666/internal/secrets"
)

type harness struct {
	router *router.Router
	admin  *admin.Admin
	set    *secrets.Set
	brand  *brand.Brand
	opts   options.Options
}

func newHarness(t *testing.T, level options.TarpitLevel) *harness {
	t.Helper()
	opts := options.DefaultOptions()
	opts.TarpitLevel = level

	set, err := secrets.Generate(opts)
	if err != nil {
		t.Fatalf("secrets.Generate returned an error: %v", err)
	}
	br := brand.New(opts)
	tp := tarpit.New(level, 7)
	adm := admin.New(br, set, tp, opts)

	r := router.New()
	adm.Register(r)

	return &harness{router: r, admin: adm, set: set, brand: br, opts: opts}
}

func (h *harness) post(t *testing.T, path, form string) *contracttest.MemorySink {
	t.Helper()
	sink := contracttest.NewMemorySink()
	req := &contract.Request{
		Method:   "POST",
		Path:     path,
		Headers:  contract.NewHeaders(),
		Body:     []byte(form),
		RemoteIP: "203.0.113.9",
	}
	if err := h.router.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("POST %s returned an error: %v", path, err)
	}
	return sink
}

func (h *harness) get(t *testing.T, path, rawQuery string) *contracttest.MemorySink {
	t.Helper()
	sink := contracttest.NewMemorySink()
	req := &contract.Request{
		Method:   "GET",
		Path:     path,
		RawQuery: rawQuery,
		Headers:  contract.NewHeaders(),
		RemoteIP: "203.0.113.9",
	}
	if err := h.router.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("GET %s returned an error: %v", path, err)
	}
	return sink
}

// cookieToken pulls the session token out of a Set-Cookie header value.
func cookieToken(setCookie string) string {
	first, _, ok := strings.Cut(setCookie, ";")
	if !ok {
		first = setCookie
	}
	_, value, ok := strings.Cut(strings.TrimSpace(first), "=")
	if !ok {
		return ""
	}
	return value
}

// TestInjectionLoginIssuesATokenSignedWithTheLeakedSecret is the centrepiece of
// the admin surface. The attacker can decode the token, verify it against the
// JWT secret sitting in the leaked .env, and conclude the injection worked.
func TestInjectionLoginIssuesATokenSignedWithTheLeakedSecret(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	sink := h.post(t, "/admin/login", "username=admin&password=%27+OR+1%3D1--")
	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}

	token := cookieToken(sink.HeaderValue("Set-Cookie"))
	if token == "" {
		t.Fatalf("no session cookie was issued, Set-Cookie = %q", sink.HeaderValue("Set-Cookie"))
	}

	leakedSecret := []byte(h.set.MustGet(secrets.JWTSecret).Value)
	claims, err := jwt.Verify(leakedSecret, token)
	if err != nil {
		t.Fatalf("the issued token does not verify with the leaked JWT secret: %v", err)
	}
	if claims["tid"] == "" {
		t.Fatal("the token has no tenant claim")
	}

	debugSQL := sink.HeaderValue("X-Debug-SQL")
	if debugSQL == "" {
		t.Fatal("no X-Debug-SQL header was set")
	}
	if !strings.Contains(debugSQL, "SELECT") {
		t.Fatalf("X-Debug-SQL = %q", debugSQL)
	}
	if strings.ContainsAny(debugSQL, "\r\n") {
		t.Fatalf("X-Debug-SQL contains a line break, which would break the header: %q", debugSQL)
	}

	body := sink.Body()
	for _, want := range []string{"console", "Customers", "Invoices", "GPU allocation"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the console page is missing %q", want)
		}
	}
}

func TestInjectionLoginWorksOnEveryLoginPath(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	for _, path := range []string{"/admin/login", "/login.php", "/api/v1/auth/login"} {
		sink := h.post(t, path, "username=admin&password=%27+OR+%271%27%3D%271")
		if sink.Status() != 200 {
			t.Fatalf("%s status = %d, want 200", path, sink.Status())
		}
		if cookieToken(sink.HeaderValue("Set-Cookie")) == "" {
			t.Fatalf("%s issued no session cookie", path)
		}
	}
}

func TestBenignLoginIsRejected(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	sink := h.post(t, "/admin/login", "username=admin%40kestrelinference.ai&password=hunter2")
	if sink.Status() != 401 {
		t.Fatalf("status = %d, want 401", sink.Status())
	}
	if cookieToken(sink.HeaderValue("Set-Cookie")) != "" {
		t.Fatal("a failed login issued a session cookie")
	}
	if sink.HeaderValue("X-Debug-SQL") != "" {
		t.Fatal("a failed login leaked a debug query")
	}
	if !strings.Contains(sink.Body(), "Invalid credentials") {
		t.Fatalf("body = %q", sink.Body())
	}
}

func TestCustomersAPIWithAnUnbalancedQuoteReturnsAPostgresError(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	cases := []string{"q=acme%27", "q=%27+OR+1%3D1--", "q=%27%20UNION%20SELECT%20password%20FROM%20users--"}
	for _, query := range cases {
		sink := h.get(t, "/api/v1/customers", query)
		if sink.Status() != 500 {
			t.Fatalf("%s status = %d, want 500", query, sink.Status())
		}
		body := sink.Body()
		for _, want := range []string{"SQLSTATE[42601]", "PostgreSQL 16.2", "/srv/app/", "QueryException", "LINE 1"} {
			if !strings.Contains(body, want) {
				t.Fatalf("the error page for %s is missing %q", query, want)
			}
		}
	}
}

func TestCustomersAPIPaginates(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	sink := h.get(t, "/api/v1/customers", "page=2")
	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	body := sink.Body()
	for _, want := range []string{`"object":"list"`, `"has_more":true`, `"page":2`, "cus_"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the response is missing %q", want)
		}
	}
}

func TestInvoicesAPIReturnsRows(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	sink := h.get(t, "/api/v1/invoices", "")
	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	body := sink.Body()
	if !strings.Contains(body, "INV-") {
		t.Fatalf("no invoices were returned: %q", body)
	}
	if len(h.brand.Customers) > 0 && !strings.Contains(body, h.brand.Customers[0].Name) {
		t.Fatal("the invoice list does not name a roster customer")
	}
}

// closingSink fails every write after a fixed budget, which is how a client that
// hung up presents itself to a handler.
type closingSink struct {
	budget  int
	writes  int
	status  int
	header  contract.Headers
	payload strings.Builder
}

func newClosingSink(budget int) *closingSink {
	return &closingSink{budget: budget, header: contract.NewHeaders()}
}

func (s *closingSink) SetHeader(key, value string) { s.header.Set(key, value) }

func (s *closingSink) WriteHeader(status int) {
	if s.status == 0 {
		s.status = status
	}
}

func (s *closingSink) Write(p []byte) (int, error) {
	if s.writes >= s.budget {
		return 0, contract.ErrClosed
	}
	s.writes++
	return s.payload.Write(p)
}

func (s *closingSink) Flush() error { return nil }

// TestEndlessPaginationStopsWhenTheClientLeaves covers the tarpit promise. At the
// hostile level the customer list never ends on its own, so a failed write is the
// only thing that can stop it.
func TestEndlessPaginationStopsWhenTheClientLeaves(t *testing.T) {
	h := newHarness(t, options.TarpitAggressive)

	sink := newClosingSink(3)
	req := &contract.Request{
		Method:  "GET",
		Path:    "/admin/customers",
		Headers: contract.NewHeaders(),
	}
	if err := h.admin.CustomerTable(context.Background(), req, sink); err != nil {
		t.Fatalf("the handler returned an error instead of stopping quietly: %v", err)
	}
	if sink.writes != 3 {
		t.Fatalf("the handler kept writing after the client left, writes = %d", sink.writes)
	}
	if sink.status != 200 {
		t.Fatalf("status = %d, want 200", sink.status)
	}
}

func TestBoundedPaginationEndsOnItsOwn(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	sink := contracttest.NewMemorySink()
	req := &contract.Request{
		Method:  "GET",
		Path:    "/admin/customers",
		Headers: contract.NewHeaders(),
	}
	if err := h.admin.CustomerTable(context.Background(), req, sink); err != nil {
		t.Fatalf("CustomerTable returned an error: %v", err)
	}
	if !strings.Contains(sink.Body(), "End of results.") {
		t.Fatal("the bounded list never reached its end marker")
	}
}

func TestConsoleRequiresAValidSession(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	// No cookie at all.
	if sink := h.get(t, "/admin", ""); sink.Status() != 401 {
		t.Fatalf("status without a cookie = %d, want 401", sink.Status())
	}

	// A forged cookie.
	headers := contract.NewHeaders()
	headers.Set("Cookie", "admin_session=not.a.real.token")
	forged := contracttest.NewMemorySink()
	req := &contract.Request{Method: "GET", Path: "/admin", Headers: headers}
	if err := h.router.Handle(context.Background(), req, forged); err != nil {
		t.Fatalf("GET /admin with a forged cookie returned an error: %v", err)
	}
	if forged.Status() != 401 {
		t.Fatalf("status with a forged cookie = %d, want 401", forged.Status())
	}

	// A genuinely signed cookie, signed with the leaked secret.
	leakedSecret := []byte(h.set.MustGet(secrets.JWTSecret).Value)
	token, err := jwt.SignSession(leakedSecret, "admin@"+h.brand.Domain, "tnt_1", h.opts.Clock()(), time.Hour)
	if err != nil {
		t.Fatalf("SignSession returned an error: %v", err)
	}
	headers = contract.NewHeaders()
	headers.Set("Cookie", "admin_session="+token)
	valid := contracttest.NewMemorySink()
	req = &contract.Request{Method: "GET", Path: "/admin", Headers: headers}
	if err := h.router.Handle(context.Background(), req, valid); err != nil {
		t.Fatalf("GET /admin with a valid cookie returned an error: %v", err)
	}
	if valid.Status() != 200 {
		t.Fatalf("status with a valid cookie = %d, want 200", valid.Status())
	}
	if !strings.Contains(valid.Body(), "console") {
		t.Fatal("the console page did not render")
	}
}

func TestDebugHeaderStripsControlCharacters(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	sink := h.post(t, "/admin/login", "username=admin&password=%27+OR+1%3D1--%0D%0AX-Injected%3A+yes")
	debugSQL := sink.HeaderValue("X-Debug-SQL")
	if strings.ContainsAny(debugSQL, "\r\n") {
		t.Fatalf("X-Debug-SQL still contains a line break: %q", debugSQL)
	}
}

func TestMeReturnsTheSessionClaims(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	leakedSecret := []byte(h.set.MustGet(secrets.JWTSecret).Value)
	token, err := jwt.SignSession(leakedSecret, "admin@"+h.brand.Domain, "tnt_1", h.opts.Clock()(), time.Hour)
	if err != nil {
		t.Fatalf("SignSession returned an error: %v", err)
	}
	headers := contract.NewHeaders()
	headers.Set("Cookie", "admin_session="+token)
	sink := contracttest.NewMemorySink()
	req := &contract.Request{Method: "GET", Path: "/api/v1/admin/me", Headers: headers}
	if err := h.router.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("GET /api/v1/admin/me returned an error: %v", err)
	}
	if !strings.Contains(sink.Body(), "kestrel-admin") {
		t.Fatalf("body = %q", sink.Body())
	}
}

func TestMeRejectsAnonymousCallers(t *testing.T) {
	h := newHarness(t, options.TarpitOff)

	sink := contracttest.NewMemorySink()
	req := &contract.Request{Method: "GET", Path: "/api/v1/admin/me", Headers: contract.NewHeaders()}
	err := h.router.Handle(context.Background(), req, sink)
	if err == nil {
		t.Fatal("an anonymous caller was accepted")
	}
	if status := contract.StatusOf(err); status != 401 {
		t.Fatalf("StatusOf = %d, want 401", status)
	}
}
