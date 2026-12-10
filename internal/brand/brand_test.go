package brand_test

import (
	"testing"
	"time"

	"major666/internal/brand"
	"major666/internal/core/options"
)

func fixedClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func TestNewUsesDefaultIdentity(t *testing.T) {
	opts := options.DefaultOptions()
	b := brand.New(opts)

	if b.Name != opts.BrandName {
		t.Fatalf("name = %q, want %q", b.Name, opts.BrandName)
	}
	if b.Domain != opts.BrandDomain {
		t.Fatalf("domain = %q, want %q", b.Domain, opts.BrandDomain)
	}
	if b.AdCopy != opts.AdCopy {
		t.Fatalf("ad copy = %q, want %q", b.AdCopy, opts.AdCopy)
	}
	if len(b.Models) == 0 {
		t.Fatal("default catalog is empty")
	}
	if len(b.GPUs) == 0 {
		t.Fatal("default GPU catalog is empty")
	}
	if len(b.Customers) == 0 {
		t.Fatal("default customer roster is empty")
	}
}

func TestBrandIsFullyRetargetable(t *testing.T) {
	opts := options.DefaultOptions()
	opts.BrandName = "Voltaic Labs"
	opts.BrandDomain = "voltaiclabs.io"
	opts.BrandTagline = "Compute without the queue"
	opts.SupportEmail = "help@voltaiclabs.io"
	opts.AdCopy = "Voltaic Labs sells the GPUs you are borrowing."

	b := brand.New(opts)

	if b.Name != "Voltaic Labs" {
		t.Fatalf("name = %q", b.Name)
	}
	if got := b.URL("/pricing"); got != "https://voltaiclabs.io/pricing" {
		t.Fatalf("URL = %q", got)
	}
	if got := b.Email("sales"); got != "sales@voltaiclabs.io" {
		t.Fatalf("Email = %q", got)
	}
	if got := b.AdCopyText(); got != "Voltaic Labs sells the GPUs you are borrowing." {
		t.Fatalf("AdCopyText = %q", got)
	}
}

func TestCatalogOverrideReplacesDefaults(t *testing.T) {
	opts := options.DefaultOptions()
	opts.Models = []options.Model{
		{ID: "acme-mini", ContextWindow: 4096, InputPerM: 0.02, OutputPerM: 0.03},
	}
	opts.GPUs = []options.GPUSKU{{ID: "h200-8x", GPUs: 8, HourlyUSD: 41.5, Region: "us-east-1"}}
	opts.Customers = []options.Customer{{Name: "Solo Customer", Plan: "starter", MRRUSD: 99, GPUHours: 4}}

	b := brand.New(opts)

	if len(b.Models) != 1 || b.Models[0].ID != "acme-mini" {
		t.Fatalf("models = %+v", b.Models)
	}
	if len(b.GPUs) != 1 || b.GPUs[0].ID != "h200-8x" {
		t.Fatalf("gpus = %+v", b.GPUs)
	}
	if len(b.Customers) != 1 || b.Customers[0].Name != "Solo Customer" {
		t.Fatalf("customers = %+v", b.Customers)
	}
	if got := b.GPUHourlyUSD(); got != 41.5 {
		t.Fatalf("GPUHourlyUSD = %v, want the overridden price", got)
	}
	if _, ok := b.ModelByID("kestrel-merlin-70b"); ok {
		t.Fatal("a default model survived an override")
	}
}

func TestModelLookupAndDefaults(t *testing.T) {
	b := brand.New(options.DefaultOptions())

	first := b.DefaultModel()
	if first.ID == "" {
		t.Fatal("DefaultModel returned an empty model")
	}
	found, ok := b.ModelByID(first.ID)
	if !ok {
		t.Fatalf("ModelByID(%q) missed a model that exists", first.ID)
	}
	if found.ID != first.ID {
		t.Fatalf("ModelByID returned %q", found.ID)
	}
	if _, ok := b.ModelByID("does-not-exist"); ok {
		t.Fatal("ModelByID found a model that does not exist")
	}

	embed := b.EmbeddingModel()
	if embed.ID == "" {
		t.Fatal("EmbeddingModel returned an empty model")
	}
	if embed.ID != "kestrel-embed-1" {
		t.Fatalf("EmbeddingModel = %q", embed.ID)
	}
}

func TestPriceUSD(t *testing.T) {
	b := brand.New(options.DefaultOptions())
	model := options.Model{ID: "priced", InputPerM: 1.00, OutputPerM: 2.00}

	cases := []struct {
		in, out int
		want    float64
	}{
		{1_000_000, 0, 1.0},
		{0, 1_000_000, 2.0},
		{500_000, 500_000, 1.5},
		{0, 0, 0},
		{-10, -10, 0},
	}
	for _, tc := range cases {
		if got := b.PriceUSD(model, tc.in, tc.out); got != tc.want {
			t.Fatalf("PriceUSD(%d, %d) = %v, want %v", tc.in, tc.out, got, tc.want)
		}
	}
}

func TestInvoicesAreDeterministic(t *testing.T) {
	clock := fixedClock(time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC))

	opts := options.DefaultOptions()
	opts.Now = clock
	first := brand.New(opts)
	second := brand.New(opts)

	invoices := first.Invoices(5)
	if len(invoices) != 5 {
		t.Fatalf("Invoices returned %d rows", len(invoices))
	}
	for i := range invoices {
		if invoices[i].ID == "" {
			t.Fatalf("invoice %d has no id", i)
		}
		if invoices[i].Customer == "" {
			t.Fatalf("invoice %d has no customer", i)
		}
		if invoices[i].AmountUSD <= 0 {
			t.Fatalf("invoice %d has a non positive amount", i)
		}
		if !invoices[i].DueAt.After(invoices[i].IssuedAt) {
			t.Fatalf("invoice %d is due before it was issued", i)
		}
		if again := first.Invoice(i); again.ID != invoices[i].ID || again.AmountUSD != invoices[i].AmountUSD {
			t.Fatalf("Invoice(%d) is not deterministic", i)
		}
		if other := second.Invoice(i); other.ID != invoices[i].ID {
			t.Fatalf("two brands with the same config disagree on invoice %d", i)
		}
	}

	if got := first.Invoices(0); len(got) != 0 {
		t.Fatalf("Invoices(0) = %d rows", len(got))
	}
	if got := first.Invoices(-3); len(got) != 0 {
		t.Fatalf("Invoices(-3) = %d rows", len(got))
	}
}

func TestFleetIsStableWithinAMinute(t *testing.T) {
	opts := options.DefaultOptions()
	opts.Now = fixedClock(time.Date(2026, 3, 14, 9, 0, 30, 0, time.UTC))
	b := brand.New(opts)

	first := b.Fleet()
	second := b.Fleet()
	if len(first) == 0 {
		t.Fatal("Fleet returned no nodes")
	}
	if len(first) != len(second) {
		t.Fatal("Fleet size changed within the same minute")
	}
	for i := range first {
		if first[i].Host != second[i].Host || first[i].Utilization != second[i].Utilization {
			t.Fatalf("node %d changed within the same minute", i)
		}
		if first[i].GPUs <= 0 {
			t.Fatalf("node %d reports no GPUs", i)
		}
		if first[i].Utilization <= 0 || first[i].Utilization > 100 {
			t.Fatalf("node %d utilization %v is out of range", i, first[i].Utilization)
		}
	}
}

func TestStatusReport(t *testing.T) {
	opts := options.DefaultOptions()
	opts.BrandName = "Kestrel Inference"
	opts.Now = fixedClock(time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC))
	b := brand.New(opts)

	report := b.Status()
	if report.Brand != "Kestrel Inference" {
		t.Fatalf("brand = %q", report.Brand)
	}
	if report.Overall == "" {
		t.Fatal("status report has no overall state")
	}
	if report.UpdatedAt.IsZero() {
		t.Fatal("status report has no timestamp")
	}
	if len(report.Nodes) == 0 {
		t.Fatal("status report has no nodes")
	}
}

func TestAdCopyFallsBackWhenEmpty(t *testing.T) {
	opts := options.DefaultOptions()
	opts.AdCopy = "   "
	b := brand.New(opts)
	if got := b.AdCopyText(); got != options.DefaultAdCopy {
		t.Fatalf("AdCopyText = %q, want the built in default", got)
	}

	var nilBrand *brand.Brand
	if got := nilBrand.AdCopyText(); got != options.DefaultAdCopy {
		t.Fatalf("nil brand AdCopyText = %q", got)
	}
}

func TestZeroValueBrandIsSafe(t *testing.T) {
	var b *brand.Brand
	if got := b.URL("/x"); got != "" {
		t.Fatalf("nil URL = %q", got)
	}
	if got := b.Email("a"); got != "" {
		t.Fatalf("nil Email = %q", got)
	}
	if _, ok := b.ModelByID("x"); ok {
		t.Fatal("nil ModelByID reported a hit")
	}
	if got := b.GPUHourlyUSD(); got != 0 {
		t.Fatalf("nil GPUHourlyUSD = %v", got)
	}
	if got := b.Invoice(0); got.ID != "" {
		t.Fatalf("nil Invoice = %+v", got)
	}
	if got := b.Fleet(); got != nil {
		t.Fatalf("nil Fleet = %v", got)
	}
}
