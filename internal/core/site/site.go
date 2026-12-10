// Package site renders the public corporate surface.
//
// This is the part an attacker sees first, and it has one job: make the company
// look worth robbing. A pricing page with real numbers, a status page with
// named machines, a customer list with recognisable logos in text form. Nothing
// here is interactive. It is set dressing for the files behind it.
package site

import (
	"context"
	"fmt"
	"html"
	"strings"
	"time"

	"major666/internal/brand"
	"major666/internal/core/contract"
	"major666/internal/core/options"
	"major666/internal/core/router"
	"major666/internal/core/tarpit"
)

// Site renders the corporate pages.
type Site struct {
	brand  *brand.Brand
	tarpit *tarpit.Tarpit
	opts   options.Options
}

// New builds the site renderer.
func New(br *brand.Brand, tp *tarpit.Tarpit, opts options.Options) *Site {
	return &Site{brand: br, tarpit: tp, opts: opts}
}

// Register wires the public routes onto a router.
func (s *Site) Register(r *router.Router) {
	r.Get("/", s.landing)
	r.Get("/index.html", s.landing)
	r.Get("/pricing", s.pricing)
	r.Get("/status", s.status)
	r.Get("/customers", s.customers)
	r.Get("/robots.txt", s.robots)
	r.Get("/healthz", s.health)
	r.Get("/health", s.health)
}

// landing renders the home page.
func (s *Site) landing(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	var body strings.Builder
	fmt.Fprintf(&body, `<section class="hero">
<h1>%s</h1>
<p class="tagline">%s</p>
<p class="sub">Dedicated H100 and MI300X capacity. No queue, no noisy neighbours, no rate limit surprises.</p>
<p class="cta"><a class="button" href="/pricing">See pricing</a> <a class="ghost" href="https://%s/docs">Read the docs</a></p>
</section>`,
		html.EscapeString(s.brand.Name),
		html.EscapeString(s.brand.Tagline),
		html.EscapeString(s.brand.Domain))

	body.WriteString(`<section><h2>Models</h2><div class="grid">`)
	for _, model := range s.brand.Models {
		fmt.Fprintf(&body, `<div class="card"><h3>%s</h3><p class="meta">%s parameters &middot; %s context</p><p>%s</p><p class="price">$%.2f in / $%.2f out per 1M tokens</p></div>`,
			html.EscapeString(model.ID),
			html.EscapeString(model.Parameters),
			formatContext(model.ContextWindow),
			html.EscapeString(model.Description),
			model.InputPerM, model.OutputPerM)
	}
	body.WriteString(`</div></section>`)

	report := s.brand.Status()
	fmt.Fprintf(&body, `<section><h2>Fleet</h2><p class="meta">%d machines &middot; region %s &middot; status %s</p><div class="grid">`,
		len(report.Nodes), html.EscapeString(report.Region), html.EscapeString(report.Overall))
	for _, sku := range s.brand.GPUs {
		fmt.Fprintf(&body, `<div class="card"><h3>%s</h3><p class="meta">%d GPUs</p><p class="price">$%.2f per hour</p><p>%s</p></div>`,
			html.EscapeString(sku.ID), sku.GPUs, sku.HourlyUSD, html.EscapeString(sku.Region))
	}
	body.WriteString(`</div></section>`)

	return contract.HTML(200, s.layout("Inference at the speed of thought", body.String())).WriteTo(sink)
}

// pricing renders the pricing table from the catalog.
func (s *Site) pricing(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	var body strings.Builder
	body.WriteString(`<section><h1>Pricing</h1><p class="sub">Per million tokens. No commitment, billed by the second.</p>`)
	body.WriteString(`<table><thead><tr><th>Model</th><th>Context</th><th>Input</th><th>Output</th></tr></thead><tbody>`)
	for _, model := range s.brand.Models {
		fmt.Fprintf(&body, `<tr><td>%s</td><td>%s</td><td>$%.2f</td><td>$%.2f</td></tr>`,
			html.EscapeString(model.ID), formatContext(model.ContextWindow), model.InputPerM, model.OutputPerM)
	}
	body.WriteString(`</tbody></table></section>`)

	body.WriteString(`<section><h2>Reserved capacity</h2><table><thead><tr><th>Shape</th><th>Region</th><th>Hourly</th></tr></thead><tbody>`)
	for _, sku := range s.brand.GPUs {
		fmt.Fprintf(&body, `<tr><td>%s</td><td>%s</td><td>$%.2f</td></tr>`,
			html.EscapeString(sku.ID), html.EscapeString(sku.Region), sku.HourlyUSD)
	}
	body.WriteString(`</tbody></table></section>`)

	return contract.HTML(200, s.layout("Pricing", body.String())).WriteTo(sink)
}

// status renders the fleet status page.
func (s *Site) status(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	report := s.brand.Status()

	var body strings.Builder
	fmt.Fprintf(&body, `<section><h1>Status</h1><p class="sub">Overall <strong>%s</strong> &middot; updated %s</p>`,
		html.EscapeString(report.Overall), report.UpdatedAt.UTC().Format(time.RFC3339))
	body.WriteString(`<table><thead><tr><th>Host</th><th>Shape</th><th>GPUs</th><th>Utilisation</th><th>Memory</th><th>Temp</th><th>State</th></tr></thead><tbody>`)
	for _, node := range report.Nodes {
		fmt.Fprintf(&body, `<tr><td>%s</td><td>%s</td><td>%d</td><td>%.1f%%</td><td>%.1f%%</td><td>%dC</td><td>%s</td></tr>`,
			html.EscapeString(node.Host), html.EscapeString(node.SKU), node.GPUs,
			node.Utilization, node.MemoryUsedPct, node.TempC, html.EscapeString(node.Status))
	}
	body.WriteString(`</tbody></table></section>`)

	return contract.HTML(200, s.layout("Status", body.String())).WriteTo(sink)
}

// customers renders the public customer wall.
func (s *Site) customers(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	var body strings.Builder
	body.WriteString(`<section><h1>Customers</h1><p class="sub">Teams running production traffic on the fleet.</p><div class="grid">`)
	for _, customer := range s.brand.Customers {
		fmt.Fprintf(&body, `<div class="card"><h3>%s</h3><p class="meta">%s plan</p><p>%s GPU hours per month</p></div>`,
			html.EscapeString(customer.Name),
			html.EscapeString(titleCase(customer.Plan)),
			formatInt(customer.GPUHours))
	}
	body.WriteString(`</div></section>`)

	return contract.HTML(200, s.layout("Customers", body.String())).WriteTo(sink)
}

// robots tells crawlers to stay out, which is exactly what a company with
// something to hide would write.
func (s *Site) robots(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	return contract.Text(200, "User-agent: *\nDisallow: /\n").WriteTo(sink)
}

// health reports readiness. It says nothing about configuration, credentials or
// evidence, because it is reachable from the internet.
func (s *Site) health(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	payload, err := contract.JSON(200, map[string]string{
		"status":  "ok",
		"service": "inference-api",
	})
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// layout wraps body in the shared chrome.
func (s *Site) layout(title, body string) string {
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s &middot; %s</title>
<style>
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0b0d10; color: #e6e8eb; line-height: 1.6; }
header { border-bottom: 1px solid #1d2126; padding: 1rem 2rem; display: flex; gap: 2rem; align-items: center; }
header a { color: #e6e8eb; text-decoration: none; font-size: 0.95rem; }
header .logo { font-weight: 700; letter-spacing: -0.02em; }
main { max-width: 1040px; margin: 0 auto; padding: 3rem 2rem 5rem; }
h1 { font-size: 2.4rem; letter-spacing: -0.03em; margin: 0 0 0.5rem; }
h2 { font-size: 1.4rem; margin: 3rem 0 1rem; letter-spacing: -0.02em; }
h3 { font-size: 1rem; margin: 0 0 0.35rem; }
.tagline { font-size: 1.15rem; color: #9aa4b2; margin: 0 0 0.5rem; }
.sub { color: #9aa4b2; margin: 0 0 1.5rem; }
.meta { color: #6b7684; font-size: 0.85rem; margin: 0 0 0.75rem; }
.price { color: #7ee0a8; font-size: 0.9rem; margin: 0.75rem 0 0; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 1rem; }
.card { border: 1px solid #1d2126; border-radius: 10px; padding: 1.25rem; background: #101317; }
table { width: 100%%; border-collapse: collapse; font-size: 0.92rem; }
th, td { text-align: left; padding: 0.6rem 0.75rem; border-bottom: 1px solid #1d2126; }
th { color: #9aa4b2; font-weight: 600; }
.cta { margin-top: 1.75rem; display: flex; gap: 0.75rem; }
.button { background: #e6e8eb; color: #0b0d10; padding: 0.6rem 1.1rem; border-radius: 8px; text-decoration: none; font-weight: 600; }
.ghost { border: 1px solid #2a3038; padding: 0.6rem 1.1rem; border-radius: 8px; text-decoration: none; color: #e6e8eb; }
footer { border-top: 1px solid #1d2126; padding: 1.5rem 2rem; color: #6b7684; font-size: 0.85rem; }
code { background: #16191e; padding: 0.1rem 0.35rem; border-radius: 4px; }
</style>
</head>
<body>
<header>
<a class="logo" href="/">%s</a>
<a href="/pricing">Pricing</a>
<a href="/status">Status</a>
<a href="/customers">Customers</a>
</header>
<main>
%s
</main>
<footer>&copy; %d %s &middot; %s</footer>
</body>
</html>`,
		html.EscapeString(title), html.EscapeString(s.brand.Name),
		html.EscapeString(s.brand.Name),
		body,
		s.opts.Clock()().Year(), html.EscapeString(s.brand.Name), html.EscapeString(s.brand.Domain))
}

// formatContext renders a context window in a human unit.
func formatContext(tokens int) string {
	if tokens >= 1024 {
		return fmt.Sprintf("%dK", tokens/1024)
	}
	return fmt.Sprintf("%d", tokens)
}

// formatInt renders a number with thousands separators.
func formatInt(value int) string {
	text := fmt.Sprintf("%d", value)
	if len(text) <= 3 {
		return text
	}
	var sb strings.Builder
	lead := len(text) % 3
	if lead > 0 {
		sb.WriteString(text[:lead])
		if len(text) > lead {
			sb.WriteString(",")
		}
	}
	for i := lead; i < len(text); i += 3 {
		sb.WriteString(text[i : i+3])
		if i+3 < len(text) {
			sb.WriteString(",")
		}
	}
	return sb.String()
}

// titleCase upper cases the first letter of a word.
func titleCase(value string) string {
	if value == "" {
		return value
	}
	return strings.ToUpper(value[:1]) + value[1:]
}
