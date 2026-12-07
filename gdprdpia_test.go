package gdprdpia_test

import (
	"encoding/json"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"github.com/jeffersongoncalves/laravel-go-gdpr"
	"github.com/jeffersongoncalves/laravel-go-gdpr-dpia"
	"github.com/jeffersongoncalves/laravel-go-gdpr-records"
	"github.com/jeffersongoncalves/laravel-go-privacy"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestScoresRisks(t *testing.T) {
	for _, c := range []struct {
		l, i int
		want gdprdpia.RiskLevel
	}{{1, 2, gdprdpia.Low}, {3, 1, gdprdpia.Medium}, {2, 3, gdprdpia.High}} {
		if got := must(gdprdpia.Score(c.l, c.i)); got != c.want {
			t.Errorf("%d x %d = %s", c.l, c.i, got)
		}
	}
	if _, err := gdprdpia.Score(4, 1); err == nil {
		t.Error("4 is out of range")
	}
}

func TestAssessmentLifecycleAndCandidates(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{
			gdpr.New(func(cfg *privacy.Config) {
				cfg.Models = []privacy.Model{
					{Name: "Patient", Table: "patients", Fields: []privacy.Field{
						gdpr.Describe(privacy.Field{Column: "diagnosis"}, gdpr.Special, "", ""),
					}},
					{Name: "Applicant", Table: "applicants", Fields: []privacy.Field{
						gdpr.Describe(privacy.Field{Column: "record"}, gdpr.Criminal, "", ""),
					}},
				}
			}),
			gdprrecords.New(),
			gdprdpia.New(func(cfg *gdprdpia.Config) { cfg.ReviewEvery = privacy.Days(-1) }),
		},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":      "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL": "sqlite::memory:",
	}), laraveltest.RefreshDatabase)
	ctx := client.Context()
	records, dpia := gdprrecords.From(ctx), gdprdpia.From(ctx)

	care := must(records.Add(ctx, gdprrecords.Activity{Name: "Patient care", Purpose: "Treat patients", Models: []string{"Patient"}}))
	must(records.Add(ctx, gdprrecords.Activity{Name: "Background checks", Purpose: "Screen applicants",
		LegalBasis: gdpr.LegalObligation, Models: []string{"Applicant", "Patient"}}))
	must(records.Add(ctx, gdprrecords.Activity{Name: "Billing", Purpose: "Invoices", LegalBasis: gdpr.Contract}))

	found := must(gdprdpia.Candidates(ctx))
	if len(found) != 2 || found[0].Activity.Name != "Background checks" || len(found[0].Reasons) != 2 ||
		found[0].Reasons[0] != "special_categories" || found[0].Reasons[1] != "criminal_data" ||
		found[1].Activity.Name != "Patient care" || len(found[1].Reasons) != 1 || found[1].Reasons[0] != "special_categories" {
		t.Fatalf("candidates = %+v", found)
	}

	content := gdprdpia.Content{Title: "Patient records", ProcessingActivityID: &care.ID}
	a := must(gdprdpia.Draft(ctx, content))
	if dpia.Approve(ctx, &a, "DPO") == nil {
		t.Error("no risks yet")
	}
	bad := content
	bad.Risks = []gdprdpia.Risk{{Title: "x", Likelihood: 0, Impact: 1}}
	if _, err := gdprdpia.Draft(ctx, bad); err == nil {
		t.Error("likelihood 0")
	}

	content.Risks = []gdprdpia.Risk{
		gdprdpia.Risk{Title: "Leak of diagnoses", Threat: gdprdpia.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Encryption at rest", 1, 3),
	}
	ok(t, gdprdpia.Revise(ctx, &a, content))
	if must(a.HighestRisk(false)) != gdprdpia.High || must(a.HighestRisk(true)) != gdprdpia.Medium {
		t.Error("highest risk")
	}
	if must(a.RequiresPriorConsultation()) {
		t.Error("medium residual risk")
	}

	ok(t, dpia.Approve(ctx, &a, "DPO"))
	if !a.IsApproved() || len(must(gdprdpia.DueForReview(ctx))) != 1 {
		t.Error("approved, review interval of -1 day")
	}
	if n := len(must(gdprdpia.Candidates(ctx))); n != 1 {
		t.Errorf("candidates = %d: patient care is assessed now", n)
	}

	var exported map[string]any
	ok(t, json.Unmarshal(must(json.Marshal(must(gdprdpia.Export(ctx, a)))), &exported))
	risk := exported["risks"].([]any)[0].(map[string]any)
	if exported["processing_activity"] != "Patient care" || risk["threat"] != "data_disclosure" || risk["level"] != "high" ||
		exported["highest_residual_risk"] != "medium" || exported["requires_prior_consultation"] != false {
		t.Errorf("exported = %v", exported)
	}
	client.Command("gdpr:dpia").AssertSuccessful().
		AssertOutputContains("Patient records | approved (review due) | 1 risk(s) | highest residual medium").
		AssertOutputContains("Needs a DPIA: Background checks (special_categories, criminal_data)")

	content.DpoOpinion = "Ok"
	ok(t, gdprdpia.Revise(ctx, &a, content))
	if a.IsApproved() || a.ApprovedBy != nil {
		t.Errorf("edits send it back to draft: %+v", a)
	}
}
