// Package brand derives the fake company from Options.
//
// Every user visible string in the honeypot comes from here. Handlers ask the
// brand for a model, a price, an invoice or a customer row rather than
// hardcoding one, which is what lets a deployer retarget the whole deception by
// editing configuration instead of code.
package brand

import (
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"major666/internal/core/options"
)

// Brand is the fully resolved fake company.
type Brand struct {
	Name         string
	Domain       string
	Tagline      string
	SupportEmail string
	AdCopy       string

	Models    []options.Model
	GPUs      []options.GPUSKU
	Customers []options.Customer

	clock func() time.Time
}

// New resolves a Brand from Options. Catalog overrides replace the defaults
// wholesale, which keeps the rule simple to reason about.
func New(opts options.Options) *Brand {
	b := &Brand{
		Name:         opts.BrandName,
		Domain:       opts.BrandDomain,
		Tagline:      opts.BrandTagline,
		SupportEmail: opts.SupportEmail,
		AdCopy:       opts.AdCopy,
		Models:       defaultModels(),
		GPUs:         defaultGPUs(),
		Customers:    defaultCustomers(),
		clock:        opts.Clock(),
	}
	if len(opts.Models) > 0 {
		b.Models = cloneModels(opts.Models)
	}
	if len(opts.GPUs) > 0 {
		b.GPUs = cloneGPUs(opts.GPUs)
	}
	if len(opts.Customers) > 0 {
		b.Customers = cloneCustomers(opts.Customers)
	}
	return b
}

// URL builds an absolute link into the fake corporate site.
func (b *Brand) URL(path string) string {
	if b == nil {
		return ""
	}
	domain := strings.TrimSuffix(strings.TrimPrefix(b.Domain, "https://"), "/")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return "https://" + domain + path
}

// Email builds an address at the fake domain.
func (b *Brand) Email(local string) string {
	if b == nil {
		return ""
	}
	return local + "@" + b.Domain
}

// ModelByID looks a model up in the catalog.
func (b *Brand) ModelByID(id string) (options.Model, bool) {
	if b == nil {
		return options.Model{}, false
	}
	for _, model := range b.Models {
		if strings.EqualFold(model.ID, id) {
			return model, true
		}
	}
	return options.Model{}, false
}

// DefaultModel returns the first catalog entry, which is the one the landing
// page and the API advertise.
func (b *Brand) DefaultModel() options.Model {
	if b == nil || len(b.Models) == 0 {
		return options.Model{}
	}
	return b.Models[0]
}

// EmbeddingModel returns the catalog entry that backs the embeddings endpoint.
func (b *Brand) EmbeddingModel() options.Model {
	if b == nil {
		return options.Model{}
	}
	for _, model := range b.Models {
		if strings.Contains(strings.ToLower(model.ID), "embed") {
			return model
		}
	}
	if len(b.Models) == 0 {
		return options.Model{}
	}
	return b.Models[len(b.Models)-1]
}

// PriceUSD computes what a request would have cost at list price. This is the
// number the attacker watches climb.
func (b *Brand) PriceUSD(model options.Model, tokensIn, tokensOut int) float64 {
	if tokensIn < 0 {
		tokensIn = 0
	}
	if tokensOut < 0 {
		tokensOut = 0
	}
	in := float64(tokensIn) / 1_000_000 * model.InputPerM
	out := float64(tokensOut) / 1_000_000 * model.OutputPerM
	return in + out
}

// GPUHourlyUSD returns the average hourly price across the fleet, used to price
// the fake GPU seconds a request consumes.
func (b *Brand) GPUHourlyUSD() float64 {
	if b == nil || len(b.GPUs) == 0 {
		return 0
	}
	var total float64
	var count int
	for _, sku := range b.GPUs {
		if sku.HourlyUSD <= 0 {
			continue
		}
		total += sku.HourlyUSD
		count++
	}
	if count == 0 {
		return 0
	}
	return total / float64(count)
}

// Invoice is one row on the fake billing console.
type Invoice struct {
	ID        string    `json:"id"`
	Customer  string    `json:"customer"`
	Plan      string    `json:"plan"`
	AmountUSD float64   `json:"amount_usd"`
	GPUHours  int       `json:"gpu_hours"`
	IssuedAt  time.Time `json:"issued_at"`
	DueAt     time.Time `json:"due_at"`
	Status    string    `json:"status"`
}

// Invoice builds the invoice at position index, deterministically. The same
// index always produces the same invoice, so a returning attacker sees a
// consistent billing history rather than a shuffled one.
func (b *Brand) Invoice(index int) Invoice {
	if b == nil || len(b.Customers) == 0 {
		return Invoice{}
	}
	if index < 0 {
		index = -index
	}
	customer := b.Customers[index%len(b.Customers)]
	seed := hashString(fmt.Sprintf("%s/%s/%d", b.Name, customer.Name, index))

	amount := customer.MRRUSD * (0.8 + float64(seed%60)/100)
	statuses := []string{"paid", "paid", "paid", "open", "open", "overdue"}
	status := statuses[seed%uint64(len(statuses))]

	now := b.clock()
	issued := now.AddDate(0, 0, -int(seed%28)-1)
	due := issued.AddDate(0, 0, 14)

	return Invoice{
		ID:        fmt.Sprintf("INV-%04d-%04d", issued.Year(), seed%10000),
		Customer:  customer.Name,
		Plan:      customer.Plan,
		AmountUSD: round2(amount),
		GPUHours:  customer.GPUHours + int(seed%40),
		IssuedAt:  issued,
		DueAt:     due,
		Status:    status,
	}
}

// Invoices builds count invoice rows.
func (b *Brand) Invoices(count int) []Invoice {
	if count < 0 {
		count = 0
	}
	out := make([]Invoice, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, b.Invoice(i))
	}
	return out
}

// GPUNode is one machine on the fake status page.
type GPUNode struct {
	Host          string  `json:"host"`
	SKU           string  `json:"sku"`
	GPUs          int     `json:"gpus"`
	Utilization   float64 `json:"utilization_pct"`
	MemoryUsedPct float64 `json:"memory_used_pct"`
	TempC         int     `json:"temp_c"`
	Status        string  `json:"status"`
}

// Fleet builds the fake fleet state for the current minute. It is stable within
// a minute so a reloaded status page does not flicker.
func (b *Brand) Fleet() []GPUNode {
	if b == nil || len(b.GPUs) == 0 {
		return nil
	}
	bucket := b.clock().Unix() / 60
	out := make([]GPUNode, 0, len(b.GPUs)*3)
	for _, sku := range b.GPUs {
		short := shortSKU(sku.ID)
		for i := 1; i <= 3; i++ {
			host := fmt.Sprintf("%s-%02d", short, i)
			seed := hashString(fmt.Sprintf("%s/%d", host, bucket))
			util := 42 + float64(seed%53)
			mem := 48 + float64((seed/7)%47)
			temp := 51 + int((seed/11)%18)
			status := "healthy"
			switch {
			case seed%37 == 0:
				status = "degraded"
			case seed%53 == 0:
				status = "draining"
			}
			out = append(out, GPUNode{
				Host:          host,
				SKU:           sku.ID,
				GPUs:          sku.GPUs,
				Utilization:   round2(util),
				MemoryUsedPct: round2(mem),
				TempC:         temp,
				Status:        status,
			})
		}
	}
	return out
}

// StatusReport is the whole status page payload.
type StatusReport struct {
	Brand       string    `json:"brand"`
	Overall     string    `json:"overall"`
	UpdatedAt   time.Time `json:"updated_at"`
	Region      string    `json:"region"`
	Nodes       []GPUNode `json:"nodes"`
	OpenTickets int       `json:"open_tickets"`
}

// Status builds the status page payload.
func (b *Brand) Status() StatusReport {
	if b == nil {
		return StatusReport{}
	}
	report := StatusReport{
		Brand:     b.Name,
		UpdatedAt: b.clock(),
		Region:    "us-east-1",
		Nodes:     b.Fleet(),
		Overall:   "operational",
	}
	for _, node := range report.Nodes {
		if node.Status != "healthy" {
			report.Overall = "degraded performance"
			break
		}
	}
	report.OpenTickets = len(report.Nodes) / 7
	return report
}

// AdCopyText returns the promotional payload that stolen credentials eventually
// produce.
func (b *Brand) AdCopyText() string {
	if b == nil {
		return options.DefaultAdCopy
	}
	if strings.TrimSpace(b.AdCopy) == "" {
		return options.DefaultAdCopy
	}
	return b.AdCopy
}

func defaultModels() []options.Model {
	return []options.Model{
		{
			ID:            "kestrel-swallow-8b",
			ContextWindow: 8192,
			InputPerM:     0.05,
			OutputPerM:    0.08,
			Parameters:    "8B",
			Description:   "Cheap general purpose model for high volume classification and extraction.",
		},
		{
			ID:            "kestrel-merlin-70b",
			ContextWindow: 32768,
			InputPerM:     0.55,
			OutputPerM:    0.75,
			Parameters:    "70B",
			Description:   "Flagship chat model, tuned for agentic tool use and long conversations.",
		},
		{
			ID:            "kestrel-peregrine-200b",
			ContextWindow: 131072,
			InputPerM:     2.10,
			OutputPerM:    2.80,
			Parameters:    "200B",
			Description:   "Long context reasoning model for repository scale analysis.",
		},
		{
			ID:            "kestrel-vision-11b",
			ContextWindow: 16384,
			InputPerM:     0.18,
			OutputPerM:    0.22,
			Parameters:    "11B",
			Description:   "Multimodal model for document and screenshot understanding.",
		},
		{
			ID:            "kestrel-embed-1",
			ContextWindow: 8192,
			InputPerM:     0.01,
			OutputPerM:    0.0,
			Parameters:    "110M",
			Description:   "Dense retrieval embedding model, 1536 dimensions.",
		},
	}
}

func defaultGPUs() []options.GPUSKU {
	return []options.GPUSKU{
		{ID: "h100-sxm-8x", GPUs: 8, HourlyUSD: 29.40, Region: "us-east-1"},
		{ID: "a100-80g-8x", GPUs: 8, HourlyUSD: 14.20, Region: "us-east-1"},
		{ID: "l40s-8x", GPUs: 8, HourlyUSD: 9.80, Region: "eu-central-1"},
		{ID: "mi300x-8x", GPUs: 8, HourlyUSD: 24.60, Region: "us-west-2"},
	}
}

func defaultCustomers() []options.Customer {
	return []options.Customer{
		{Name: "Northwind Analytics", Plan: "scale", MRRUSD: 8420, GPUHours: 2100},
		{Name: "Halcyon Health", Plan: "enterprise", MRRUSD: 24500, GPUHours: 6800},
		{Name: "Bright Ledger", Plan: "growth", MRRUSD: 3180, GPUHours: 720},
		{Name: "Meridian Legal", Plan: "enterprise", MRRUSD: 19800, GPUHours: 4100},
		{Name: "Corvid Robotics", Plan: "scale", MRRUSD: 6120, GPUHours: 1550},
		{Name: "Lumen Retail", Plan: "growth", MRRUSD: 2740, GPUHours: 610},
		{Name: "Atlas Freight", Plan: "scale", MRRUSD: 7330, GPUHours: 1890},
		{Name: "Pinecrest Media", Plan: "starter", MRRUSD: 480, GPUHours: 95},
		{Name: "Vantage Research", Plan: "enterprise", MRRUSD: 31200, GPUHours: 9100},
		{Name: "Cobalt Studio", Plan: "growth", MRRUSD: 2260, GPUHours: 540},
	}
}

func cloneModels(in []options.Model) []options.Model {
	out := make([]options.Model, len(in))
	copy(out, in)
	return out
}

func cloneGPUs(in []options.GPUSKU) []options.GPUSKU {
	out := make([]options.GPUSKU, len(in))
	copy(out, in)
	return out
}

func cloneCustomers(in []options.Customer) []options.Customer {
	out := make([]options.Customer, len(in))
	copy(out, in)
	return out
}

func shortSKU(id string) string {
	parts := strings.Split(id, "-")
	if len(parts) == 0 {
		return "gpu"
	}
	if len(parts[0]) <= 3 {
		return parts[0]
	}
	return parts[0][:3]
}

func hashString(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
