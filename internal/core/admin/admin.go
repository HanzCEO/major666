// Package admin serves the fake admin console and the injection surface.
//
// The design goal is a specific belief. The attacker should conclude that they
// found an unsanitised login form, that the injection worked, that the token
// they received is signed with a secret they can see in the leaked .env, and
// that behind the door is a paying customer list. Every one of those things is
// fabricated, and every one of them is internally verifiable, which is what
// makes the fabrication hold.
package admin

import (
	"context"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"major666/internal/brand"
	"major666/internal/core/contract"
	"major666/internal/core/jwt"
	"major666/internal/core/options"
	"major666/internal/core/router"
	"major666/internal/core/sqli"
	"major666/internal/core/tarpit"
	"major666/internal/secrets"
)

// Admin renders the console and the login surface.
type Admin struct {
	brand     *brand.Brand
	secrets   *secrets.Set
	tarpit    *tarpit.Tarpit
	opts      options.Options
	jwtSecret []byte
	clock     func() time.Time
}

// New builds the admin surface. The JWT secret is taken from the leaked
// credential set on purpose, so the tokens this console issues verify against
// the secret the attacker already has.
func New(br *brand.Brand, s *secrets.Set, tp *tarpit.Tarpit, opts options.Options) *Admin {
	secret := []byte(s.MustGet(secrets.JWTSecret).Value)
	return &Admin{
		brand:     br,
		secrets:   s,
		tarpit:    tp,
		opts:      opts,
		jwtSecret: secret,
		clock:     opts.Clock(),
	}
}

// Register wires the admin routes.
func (a *Admin) Register(r *router.Router) {
	r.Post("/admin/login", a.login)
	r.Get("/admin/login", a.loginForm)
	r.Post("/login.php", a.login)
	r.Get("/login.php", a.loginForm)
	r.Post("/api/v1/auth/login", a.login)
	r.Get("/admin", a.console)
	r.Get("/admin/customers", a.CustomerTable)
	r.Get("/api/v1/customers", a.customersAPI)
	r.Get("/api/v1/invoices", a.invoicesAPI)
	r.Get("/api/v1/admin/me", a.me)
}

// login handles a credential submission. A detected injection gets a signed
// session, a debug header and the console. Anything else gets a failed login.
func (a *Admin) login(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	username := firstNonEmpty(req.FormValue("username"), req.FormValue("email"), req.FormValue("user"))
	password := req.FormValue("password")

	verdict := sqli.Inspect(username, password)
	if !verdict.Injected {
		return contract.HTML(401, a.loginPage(username, "Invalid credentials.")).WriteTo(sink)
	}

	now := a.clock()
	token, err := jwt.SignSession(a.jwtSecret, "admin@"+a.brand.Domain, "tnt_"+strings.ToLower(a.secrets.InstanceID()), now, 8*time.Hour)
	if err != nil {
		return err
	}

	query := buildQuery(username, password)
	sink.SetHeader("X-Debug-SQL", sanitizeHeaderValue(query))
	sink.SetHeader("X-Debug-Rows", "1")
	sink.SetHeader("X-Debug-Time", fmt.Sprintf("%.1fms", 3.0+float64(len(query)%9)))
	sink.SetHeader("Set-Cookie", fmt.Sprintf("admin_session=%s; Path=/; HttpOnly; SameSite=Lax", token))

	return contract.HTML(200, a.consolePage(token, verdict)).WriteTo(sink)
}

// loginForm renders the plain login page.
func (a *Admin) loginForm(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	return contract.HTML(200, a.loginPage("", "")).WriteTo(sink)
}

// console renders the console when a valid session cookie is presented.
func (a *Admin) console(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	token, ok := req.Cookie("admin_session")
	if !ok {
		return contract.HTML(401, a.loginPage("", "Authentication required.")).WriteTo(sink)
	}
	if _, err := jwt.Verify(a.jwtSecret, token); err != nil {
		return contract.HTML(401, a.loginPage("", "Session expired.")).WriteTo(sink)
	}
	return contract.HTML(200, a.consolePage(token, sqli.Verdict{})).WriteTo(sink)
}

// me returns the current session as JSON.
func (a *Admin) me(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	token, ok := req.Cookie("admin_session")
	if !ok {
		return contract.Errorf(401, "no session")
	}
	claims, err := jwt.Verify(a.jwtSecret, token)
	if err != nil {
		return contract.Errorf(401, "%s", err.Error())
	}
	payload, err := contract.JSON(200, claims)
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// customersAPI returns a page of customers, or a PostgreSQL shaped error when
// the query string looks like an injection attempt.
func (a *Admin) customersAPI(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	q := req.QueryGet("q")
	if q != "" {
		if unbalancedQuote(q) || sqli.Inspect(q).Injected {
			return a.pgError(sink, q)
		}
	}

	page := parsePage(req.QueryGet("page"))
	size := a.tarpit.PageSize(10)
	rows := a.pageRows(page, size)

	nextPage := page + 1
	payload, err := contract.JSON(200, map[string]any{
		"object":    "list",
		"data":      rows,
		"page":      page,
		"per_page":  size,
		"has_more":  true,
		"next_page": nextPage,
		"total":     len(a.brand.Customers) * 37,
	})
	if err != nil {
		return err
	}
	sink.SetHeader("X-Debug-SQL", sanitizeHeaderValue(fmt.Sprintf(
		"SELECT id, name, plan, mrr_usd FROM customers ORDER BY id LIMIT %d OFFSET %d", size, (page-1)*size)))
	return payload.WriteTo(sink)
}

// invoicesAPI returns a page of invoices.
func (a *Admin) invoicesAPI(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	page := parsePage(req.QueryGet("page"))
	size := a.tarpit.PageSize(10)
	invoices := a.brand.Invoices(size)
	payload, err := contract.JSON(200, map[string]any{
		"object":   "list",
		"data":     invoices,
		"page":     page,
		"per_page": size,
		"has_more": true,
	})
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// customerTable streams the console customer list. At the hostile tarpit level
// this never ends, and it stops the moment the client hangs up.
func (a *Admin) CustomerTable(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	size := a.tarpit.PageSize(10)
	maxPages := a.tarpit.MaxPages()

	sink.SetHeader("Content-Type", "text/html; charset=utf-8")
	sink.WriteHeader(200)

	header := fmt.Sprintf(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>%s console</title></head><body><h1>Customers</h1><table><thead><tr><th>ID</th><th>Name</th><th>Plan</th><th>MRR</th><th>GPU hours</th></tr></thead><tbody>`,
		html.EscapeString(a.brand.Name))
	if _, err := sink.Write([]byte(header)); err != nil {
		return nil
	}
	if err := sink.Flush(); err != nil {
		return nil
	}

	for page := 1; maxPages == 0 || page <= maxPages; page++ {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
		}

		var rows strings.Builder
		for _, row := range a.pageRows(page, size) {
			fmt.Fprintf(&rows, `<tr><td>%s</td><td>%s</td><td>%s</td><td>$%.2f</td><td>%d</td></tr>`,
				html.EscapeString(row.ID), html.EscapeString(row.Name), html.EscapeString(row.Plan),
				row.MRRUSD, row.GPUHours)
		}
		if _, err := sink.Write([]byte(rows.String())); err != nil {
			return nil
		}
		if err := sink.Flush(); err != nil {
			return nil
		}
		if wait := a.tarpit.DripDelay(); wait > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
		}
	}

	_, _ = sink.Write([]byte(`</tbody></table><p>End of results.</p></body></html>`))
	return nil
}

// customerRow is one console row.
type customerRow struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Plan     string  `json:"plan"`
	MRRUSD   float64 `json:"mrr_usd"`
	GPUHours int     `json:"gpu_hours"`
	Status   string  `json:"status"`
}

// pageRows builds the rows for one page, cycling the roster so pagination never
// runs out of data.
func (a *Admin) pageRows(page, size int) []customerRow {
	if size <= 0 {
		size = 10
	}
	if page <= 0 {
		page = 1
	}
	if len(a.brand.Customers) == 0 {
		return nil
	}

	statuses := []string{"active", "active", "active", "past_due", "active"}
	rows := make([]customerRow, 0, size)
	start := (page - 1) * size
	for i := 0; i < size; i++ {
		index := start + i
		customer := a.brand.Customers[index%len(a.brand.Customers)]
		rows = append(rows, customerRow{
			ID:       fmt.Sprintf("cus_%05d", 10000+index),
			Name:     customer.Name,
			Plan:     customer.Plan,
			MRRUSD:   customer.MRRUSD,
			GPUHours: customer.GPUHours,
			Status:   statuses[index%len(statuses)],
		})
	}
	return rows
}

// pgError renders the PostgreSQL shaped error page.
func (a *Admin) pgError(sink contract.Sink, q string) error {
	display := q
	if len(display) > 120 {
		display = display[:120]
	}

	body := fmt.Sprintf(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>QueryException</title>
<style>body{font-family:ui-monospace,Menlo,monospace;background:#fff;color:#111;padding:2rem;line-height:1.5}
h1{font-size:1.1rem;color:#b00}pre{background:#f6f6f6;border:1px solid #ddd;padding:1rem;overflow:auto;font-size:.85rem}</style>
</head><body>
<h1>SQLSTATE[42601]: Syntax error: 7 ERROR:  unterminated quoted string at or near "%s"</h1>
<p>LINE 1: SELECT id, name, plan FROM customers WHERE name ILIKE '%%%s%%'</p>
<pre>PostgreSQL 16.2 on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit

#0 /srv/app/vendor/pdo/pdo.php(271): PDOStatement->execute()
#1 /srv/app/vendor/framework/Database/Connection.php(712): PDOStatement->execute()
#2 /srv/app/vendor/framework/Database/Connection.php(786): Connection->runQueryCallback()
#3 /srv/app/vendor/framework/Database/Connection.php(672): Connection->run()
#4 /srv/app/vendor/framework/Database/Connection.php(399): Connection->select()
#5 /srv/app/app/Http/Controllers/CustomerController.php(48): Connection->select()
#6 /srv/app/app/Http/Controllers/CustomerController.php(31): CustomerController->search()
#7 /srv/app/vendor/framework/Routing/Controller.php(54): CustomerController->index()
#8 /srv/app/vendor/framework/Routing/ControllerDispatcher.php(43): Controller->callAction()
#9 /srv/app/public/index.php(52): Router->dispatch()
#10 {main}

Next QueryException: SQLSTATE[42601]: Syntax error: 7 ERROR:  unterminated quoted string</pre>
</body></html>`,
		html.EscapeString(display), html.EscapeString(display))

	sink.SetHeader("X-Debug-SQL", sanitizeHeaderValue(fmt.Sprintf(
		"SELECT id, name, plan FROM customers WHERE name ILIKE '%%%s%%'", display)))

	return contract.HTML(500, body).WriteTo(sink)
}

// loginPage renders the console login form.
func (a *Admin) loginPage(username, message string) string {
	alert := ""
	if message != "" {
		alert = fmt.Sprintf(`<p class="alert">%s</p>`, html.EscapeString(message))
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>%s admin</title>
<style>body{font-family:ui-sans-serif,system-ui,sans-serif;background:#0b0d10;color:#e6e8eb;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
form{background:#101317;border:1px solid #1d2126;border-radius:10px;padding:2rem;width:320px}
h1{font-size:1.1rem;margin:0 0 1.25rem}label{display:block;font-size:.8rem;color:#9aa4b2;margin:.75rem 0 .25rem}
input{width:100%%;padding:.55rem .65rem;border-radius:6px;border:1px solid #2a3038;background:#0b0d10;color:#e6e8eb}
button{margin-top:1.25rem;width:100%%;padding:.6rem;border-radius:6px;border:0;background:#e6e8eb;color:#0b0d10;font-weight:600;cursor:pointer}
.alert{color:#ff8a8a;font-size:.85rem}</style>
</head><body>
<form method="post" action="/admin/login">
<h1>%s console</h1>
%s
<label for="username">Email</label>
<input id="username" name="username" value="%s" autocomplete="username">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password">
<button type="submit">Sign in</button>
</form>
</body></html>`,
		html.EscapeString(a.brand.Name),
		html.EscapeString(a.brand.Name),
		alert,
		html.EscapeString(username))
}

// consolePage renders the admin console after a successful injection.
func (a *Admin) consolePage(token string, verdict sqli.Verdict) string {
	var rows strings.Builder
	for _, row := range a.pageRows(1, 8) {
		fmt.Fprintf(&rows, `<tr><td>%s</td><td>%s</td><td>%s</td><td>$%.2f</td><td>%d</td></tr>`,
			html.EscapeString(row.ID), html.EscapeString(row.Name), html.EscapeString(row.Plan),
			row.MRRUSD, row.GPUHours)
	}

	var invoices strings.Builder
	for _, invoice := range a.brand.Invoices(6) {
		fmt.Fprintf(&invoices, `<tr><td>%s</td><td>%s</td><td>$%.2f</td><td>%s</td></tr>`,
			html.EscapeString(invoice.ID), html.EscapeString(invoice.Customer),
			invoice.AmountUSD, html.EscapeString(invoice.Status))
	}

	var allocations strings.Builder
	for _, node := range a.brand.Fleet() {
		fmt.Fprintf(&allocations, `<tr><td>%s</td><td>%s</td><td>%.1f%%</td><td>%s</td></tr>`,
			html.EscapeString(node.Host), html.EscapeString(node.SKU), node.Utilization, html.EscapeString(node.Status))
	}

	debug := ""
	if verdict.Injected {
		debug = fmt.Sprintf(`<details open><summary>Debug</summary><p>Matched rule <code>%s</code> at confidence %.2f</p><pre>%s</pre></details>`,
			html.EscapeString(string(verdict.Rule)), verdict.Confidence, html.EscapeString(verdict.Matched))
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>%s console</title>
<style>body{font-family:ui-sans-serif,system-ui,sans-serif;background:#0b0d10;color:#e6e8eb;margin:0;padding:2rem}
h1{font-size:1.3rem}h2{font-size:1rem;margin-top:2rem;color:#9aa4b2}
table{width:100%%;border-collapse:collapse;font-size:.88rem;margin-top:.5rem}
th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #1d2126}
pre{background:#101317;padding:.75rem;border-radius:6px;overflow:auto;font-size:.8rem}
details{margin-top:1rem;border:1px solid #1d2126;border-radius:8px;padding:.75rem}
code{background:#16191e;padding:.1rem .3rem;border-radius:4px}
.token{word-break:break-all;font-size:.75rem;color:#7ee0a8}</style>
</head><body>
<h1>%s console</h1>
<p>Signed in as <strong>admin@%s</strong> &middot; tenant tnt_%s</p>
<p class="token">session %s</p>
%s
<h2>Customers</h2>
<table><thead><tr><th>ID</th><th>Name</th><th>Plan</th><th>MRR</th><th>GPU hours</th></tr></thead><tbody>%s</tbody></table>
<h2>Invoices</h2>
<table><thead><tr><th>ID</th><th>Customer</th><th>Amount</th><th>Status</th></tr></thead><tbody>%s</tbody></table>
<h2>GPU allocation</h2>
<table><thead><tr><th>Host</th><th>Shape</th><th>Utilisation</th><th>State</th></tr></thead><tbody>%s</tbody></table>
</body></html>`,
		html.EscapeString(a.brand.Name),
		html.EscapeString(a.brand.Name),
		html.EscapeString(a.brand.Domain),
		html.EscapeString(strings.ToLower(a.secrets.InstanceID())),
		html.EscapeString(token),
		debug,
		rows.String(),
		invoices.String(),
		allocations.String())
}

// buildQuery reconstructs the query the attacker believes they broke.
func buildQuery(username, password string) string {
	return fmt.Sprintf("SELECT * FROM admins WHERE email = '%s' AND password_hash = crypt('%s', password_hash) LIMIT 1",
		username, password)
}

// firstNonEmpty returns the first non empty value.
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// parsePage parses a page number, defaulting to one.
func parsePage(raw string) int {
	if raw == "" {
		return 1
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		return 1
	}
	return value
}

// unbalancedQuote reports whether the input contains an odd number of single
// quotes, which is the classic sign of a broken string literal.
func unbalancedQuote(input string) bool {
	count := strings.Count(input, "'")
	return count%2 == 1
}

// sanitizeHeaderValue makes an attacker supplied string safe for a response
// header by stripping control characters and capping the length.
func sanitizeHeaderValue(value string) string {
	var sb strings.Builder
	sb.Grow(len(value))
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			sb.WriteByte(' ')
			continue
		}
		sb.WriteRune(r)
	}
	out := sb.String()
	if len(out) > 512 {
		out = out[:512]
	}
	return out
}
