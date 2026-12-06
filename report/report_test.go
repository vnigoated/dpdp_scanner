package report

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vnigoated/dpdp_scanner/datamap"
	"github.com/vnigoated/dpdp_scanner/db"
	"github.com/vnigoated/dpdp_scanner/demo"
	"github.com/vnigoated/dpdp_scanner/scan"
)

func demoReport(t *testing.T) (*Report, *db.Conn) {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Open("sqlite://"+filepath.ToSlash(filepath.Join(t.TempDir(), "shop.db")), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := demo.Create(ctx, conn, false); err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(ctx, conn, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := Collect(ctx, conn, res.Map)
	if err != nil {
		t.Fatal(err)
	}
	return r, conn
}

func cols(cs []ColumnRef) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Table+"."+c.Column)
	}
	return strings.Join(out, ",")
}

func TestReportFindings(t *testing.T) {
	r, _ := demoReport(t)
	if r.SubjectRows != demo.Users {
		t.Errorf("subject rows = %d, want %d", r.SubjectRows, demo.Users)
	}
	if r.PersonalTables != 6 || r.PersonalColumns != 13 {
		t.Errorf("personal tables/columns = %d/%d, want 6/13", r.PersonalTables, r.PersonalColumns)
	}
	if r.CoveredColumns != 12 || r.CoveragePct != 92 {
		t.Errorf("coverage = %d cols, %d%%", r.CoveredColumns, r.CoveragePct)
	}
	if len(r.NotLinked) != 1 || r.NotLinked[0].Table != "marketing_leads" || r.NotLinked[0].Rows != 10 {
		t.Errorf("not linked = %+v", r.NotLinked)
	}
	if len(r.Guessed) != 1 || r.Guessed[0].Table != "support_tickets" {
		t.Errorf("guessed = %+v", r.Guessed)
	}
	if got := cols(r.HighRisk); got != "orders.payment_upi,users.aadhaar,users.pan" {
		t.Errorf("high risk = %s", got)
	}
	if got := cols(r.FreeText); got != "support_tickets.message" {
		t.Errorf("free text = %s", got)
	}
	if got := cols(r.SoftDelete); got != "users.deleted_at" {
		t.Errorf("soft delete = %s", got)
	}
	status := map[string]string{}
	for _, c := range r.Checks {
		status[c.Question] = c.Status
	}
	want := map[string]string{
		"Can you erase one person's data from every table that holds it?":           Gap,
		"Are the links between tables and users reliable?":                          Warn,
		"Do you store government IDs or payment identifiers?":                       Warn,
		"If this database leaked, could you list the affected people within hours?": Gap,
		"Are copies in SaaS tools (CRM, email, analytics, payments) erased too?":    Unknown,
		"Do you know where personal data is stored in this database?":               OK,
	}
	for q, s := range want {
		if status[q] != s {
			t.Errorf("check %q = %q, want %q", q, status[q], s)
		}
	}
}

func TestReportHTMLHasNoPersonalData(t *testing.T) {
	r, conn := demoReport(t)
	var buf bytes.Buffer
	if err := r.HTML(&buf); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, s := range []string{"DPDP engineering readiness check", "marketing_leads", "Gap", "Can&#39;t tell", "not legal advice"} {
		if !strings.Contains(html, s) {
			t.Errorf("HTML missing %q", s)
		}
	}
	// No sampled value may appear in the report.
	rows, err := conn.DB.Query("SELECT email, phone, pan, aadhaar FROM users")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var e, p, pan, a string
		if err := rows.Scan(&e, &p, &pan, &a); err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{e, p, pan, a} {
			if strings.Contains(html, v) {
				t.Fatalf("report contains a personal value")
			}
		}
	}
	if strings.Contains(html, "<script") {
		t.Error("report should not contain scripts")
	}
}

// Bank account, passport, voter ID and driving licence numbers are government or
// payment IDs and are listed as high risk. A GSTIN is in the public GST register, so
// it is labelled but not listed.
func TestIndianIDCategories(t *testing.T) {
	m := &datamap.Map{
		Subject: datamap.Subject{Table: "users", Key: "id"},
		Tables: map[string]*datamap.Table{"users": {
			Link: &datamap.Link{Column: "id"},
			Columns: map[string]*datamap.Column{
				"bank_account_number": {Category: "bank_account"},
				"dl_number":           {Category: "driving_licence"},
				"gstin":               {Category: "gstin"},
				"passport_no":         {Category: "passport"},
				"voter_id":            {Category: "voter_id"},
			},
		}},
	}
	r := Build(m, nil, nil)
	for _, c := range r.Categories {
		if c.Label == c.Category {
			t.Errorf("category %s has no plain-language label", c.Category)
		}
	}
	want := "users.bank_account_number,users.dl_number,users.passport_no,users.voter_id"
	if got := cols(r.HighRisk); got != want {
		t.Errorf("high risk = %s, want %s", got, want)
	}
}

func TestGroupIN(t *testing.T) {
	cases := map[int64]string{0: "0", 999: "999", 1000: "1,000", 123456: "1,23,456", 987654: "9,87,654", 1000000: "10,00,000", 1000001: "10,00,000+"}
	for n, want := range cases {
		if got := formatRows(n); got != want {
			t.Errorf("formatRows(%d) = %s, want %s", n, got, want)
		}
	}
}
