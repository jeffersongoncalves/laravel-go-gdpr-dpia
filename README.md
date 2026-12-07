![Laravel Go GDPR DPIA](banners/laravel-go-gdpr-dpia.png)

# Laravel Go GDPR DPIA

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-gdpr-dpia?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-gdpr-dpia/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-gdpr-dpia/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-gdpr-dpia/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-gdpr-dpia?style=flat-square)](LICENSE.md)

GDPR data protection impact assessments (DPIA, Art. 35) for [Laravel for Go](https://go.laravel.com): describe a processing activity's necessity, score its risks (likelihood x impact, 1 to 3, LINDDUN threats) before and after the measures, record the DPO opinion, approve it and review it periodically; a high residual risk calls for prior consultation of the supervisory authority (Art. 36). `Candidates` lists the [laravel-go-gdpr-records](https://github.com/jeffersongoncalves/laravel-go-gdpr-records) activities that likely need one (Art. 35(3)(b)).

Go port of [jeffersongoncalves/laravel-gdpr-dpia](https://github.com/jeffersongoncalves/laravel-gdpr-dpia).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-gdpr-dpia
```

```go
laravel.Options{
	Packages: []laravel.Package{
		gdpr.New(func(cfg *privacy.Config) { cfg.Models = ... }),
		gdprrecords.New(),
		gdprdpia.New(), // gdpr_impact_assessments migration + gdpr:dpia
	},
}
```

| Env | Default | |
|---|---|---|
| `GDPR_DPIA_REVIEW_MONTHS` | `12` | Months between reviews of an approved assessment |

## Usage

```go
a, err := gdprdpia.Draft(ctx, gdprdpia.Content{
	Title: "Patient records", ProcessingActivityID: &care.ID, Necessity: "...",
	Risks: []gdprdpia.Risk{
		gdprdpia.Risk{Title: "Leak of diagnoses", Threat: gdprdpia.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Encryption at rest", 1, 3),
	},
})
a.HighestRisk(false)           // high (2 x 3)
a.HighestRisk(true)            // medium, after the measures
a.RequiresPriorConsultation()  // high residual risk: consult the authority (Art. 36(1))

gdprdpia.From(ctx).Approve(ctx, &a, "DPO") // next review in 12 months
gdprdpia.Revise(ctx, &a, content)          // any edit sends it back to draft
gdprdpia.DueForReview(ctx)
gdprdpia.Candidates(ctx)                   // special_categories (Art. 9), criminal_data (Art. 10)
gdprdpia.Export(ctx, a)                    // JSON-ready, each risk with level and residual_level
```

Profiling and systematic monitoring (Art. 35(3)(a) and (c)) still need your judgment: `Candidates` only flags the declared special category and criminal data.

```bash
your-app gdpr:dpia [--json]
```

Errors come back as `error` (a likelihood or impact outside 1 to 3, approving without risks, query errors). Differences from the PHP package: no admin screen or PDF; the review interval is a `privacy.Period` in code (`GDPR_DPIA_REVIEW_MONTHS` from env).

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
