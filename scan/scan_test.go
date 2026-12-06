package scan

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vnigoated/dpdp_scanner/datamap"
	"github.com/vnigoated/dpdp_scanner/db"
	"github.com/vnigoated/dpdp_scanner/demo"
)

// scanDemo creates the demo shop and scans it. Set DPDP_TEST_DSN to run against
// Postgres or MySQL instead of SQLite (the demo tables are dropped and recreated).
func scanDemo(t *testing.T) (*datamap.Map, *db.Conn) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dsn := os.Getenv("DPDP_TEST_DSN")
	if dsn == "" {
		dsn = "sqlite://" + filepath.ToSlash(filepath.Join(dir, "shop.db"))
	}
	conn, err := db.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := demo.Create(ctx, conn, true); err != nil {
		t.Fatal(err)
	}
	res, err := Run(ctx, conn, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// The map must survive a save and load.
	p := filepath.Join(dir, "datamap.yaml")
	if err := res.Map.Save(p); err != nil {
		t.Fatal(err)
	}
	m, err := datamap.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return m, conn
}

func TestScanFindsDemoData(t *testing.T) {
	m, _ := scanDemo(t)
	if m.Subject.Table != "users" || m.Subject.Key != "id" {
		t.Fatalf("subject = %+v, want users.id", m.Subject)
	}
	want := map[string]string{
		"users.full_name":               "name",
		"users.email":                   "email",
		"users.phone":                   "phone",
		"users.pan":                     "pan",
		"users.aadhaar":                 "aadhaar",
		"users.dob":                     "date_of_birth",
		"users.gender":                  "gender",
		"addresses.line1":               "address",
		"addresses.pincode":             "pincode",
		"orders.payment_upi":            "upi_id",
		"support_tickets.message":       "free_text",
		"login_events.ip_address":       "ip_address",
		"marketing_leads.contact_email": "email",
	}
	for k, cat := range want {
		tn, cn, _ := strings.Cut(k, ".")
		tbl := m.Tables[tn]
		if tbl == nil || tbl.Columns[cn] == nil {
			t.Errorf("%s not found by scan", k)
			continue
		}
		if got := tbl.Columns[cn].Category; got != cat {
			t.Errorf("%s category = %s, want %s", k, got, cat)
		}
	}
	if _, ok := m.Tables["products"]; ok {
		t.Error("products has no personal data and no link; it should not be in the map")
	}
	checkLink := func(table, col, parent string, guessed bool) {
		l := m.Tables[table].Link
		if l == nil || l.Column != col || l.Parent != parent || l.Guessed != guessed {
			t.Errorf("%s link = %+v, want column=%s parent=%q guessed=%v", table, l, col, parent, guessed)
		}
	}
	checkLink("addresses", "user_id", "", false)
	checkLink("orders", "user_id", "", false)
	checkLink("order_items", "order_id", "orders", false)
	checkLink("support_tickets", "customer_id", "", true)
	checkLink("login_events", "user_id", "", false)
	if m.Tables["marketing_leads"].Link != nil {
		t.Error("marketing_leads has no link to users")
	}
	if m.Confirmed {
		t.Error("a fresh scan must not be confirmed")
	}
	order, err := m.ProcessingOrder()
	if err != nil || order[0] != "order_items" || order[len(order)-1] != "users" {
		t.Errorf("processing order = %v, %v", order, err)
	}
}

func TestCheckMap(t *testing.T) {
	m, conn := scanDemo(t)
	ctx := context.Background()
	if err := CheckMap(ctx, conn, m); err != nil {
		t.Fatalf("fresh map should match the database: %v", err)
	}
	m.Tables["users"].Columns["nickname"] = &datamap.Column{Category: "name"}
	err := CheckMap(ctx, conn, m)
	if err == nil || !strings.Contains(err.Error(), "users.nickname") {
		t.Fatalf("expected a missing-column error, got %v", err)
	}
}

func TestSubjectOverride(t *testing.T) {
	_, conn := scanDemo(t)
	res, err := Run(context.Background(), conn, Options{SubjectTable: "addresses"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Map.Subject.Table != "addresses" || res.Map.Subject.Key != "id" {
		t.Fatalf("subject = %+v", res.Map.Subject)
	}
	if _, err := Run(context.Background(), conn, Options{SubjectTable: "nope"}); err == nil {
		t.Fatal("unknown subject table should fail")
	}
}

// A read-only database user must get the same data map as the owner. On
// Postgres, information_schema hides constraints of tables the user does not
// own, which once made read-only scans miss every primary and foreign key.
// Runs only against Postgres (DPDP_TEST_DSN), as a user allowed to create roles.
func TestReadOnlyUserSameMap(t *testing.T) {
	dsn := os.Getenv("DPDP_TEST_DSN")
	if !strings.HasPrefix(dsn, "postgres") {
		t.Skip("needs DPDP_TEST_DSN pointing at Postgres")
	}
	ctx := context.Background()
	owner, conn := scanDemo(t)

	const role, pass = "dpdp_scan_ro_test", "ro-test"
	for _, q := range []string{
		`DO $$ BEGIN IF EXISTS (SELECT FROM pg_roles WHERE rolname = '` + role + `') THEN
			EXECUTE 'DROP OWNED BY ` + role + `'; EXECUTE 'DROP ROLE ` + role + `'; END IF; END $$`,
		`CREATE ROLE ` + role + ` LOGIN PASSWORD '` + pass + `'`,
		`GRANT USAGE ON SCHEMA public TO ` + role,
		`GRANT SELECT ON ALL TABLES IN SCHEMA public TO ` + role,
	} {
		if _, err := conn.DB.ExecContext(ctx, q); err != nil {
			t.Skipf("cannot create a read-only role here: %v", err)
		}
	}
	t.Cleanup(func() {
		conn.DB.ExecContext(ctx, `DROP OWNED BY `+role)
		conn.DB.ExecContext(ctx, `DROP ROLE `+role)
	})

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, pass)
	ro, err := db.Open(u.String(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	res, err := Run(ctx, ro, Options{})
	if err != nil {
		t.Fatalf("scan as read-only user: %v", err)
	}
	got := res.Map

	if got.Subject != owner.Subject {
		t.Errorf("subject: read-only %+v, owner %+v", got.Subject, owner.Subject)
	}
	if a, b := strings.Join(got.TableNames(), ","), strings.Join(owner.TableNames(), ","); a != b {
		t.Fatalf("tables: read-only %s, owner %s", a, b)
	}
	for _, n := range owner.TableNames() {
		if a, b := got.Describe(n), owner.Describe(n); a != b {
			t.Errorf("%s link: read-only %q, owner %q", n, a, b)
		}
		if a, b := strings.Join(got.Tables[n].PrimaryKey, ","), strings.Join(owner.Tables[n].PrimaryKey, ","); a != b {
			t.Errorf("%s primary key: read-only %q, owner %q", n, a, b)
		}
	}
}

// A plain "name" column in the table that identifies a person is that person's
// name, even when the table has an unusual name.
func TestNameInSubjectTable(t *testing.T) {
	ctx := context.Background()
	conn, err := db.Open("sqlite://"+filepath.ToSlash(filepath.Join(t.TempDir(), "apps.db")), "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{
		`CREATE TABLE pilot_applications (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, company TEXT)`,
		`INSERT INTO pilot_applications (name, email, company) VALUES ('Asha Rao', 'asha@example.in', 'Acme'), ('Ravi K', 'ravi@example.in', 'Beta')`,
		`CREATE TABLE plans (id INTEGER PRIMARY KEY, name TEXT)`,
	} {
		if _, err := conn.DB.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Run(ctx, conn, Options{SubjectTable: "pilot_applications"})
	if err != nil {
		t.Fatal(err)
	}
	cols := res.Map.Tables["pilot_applications"].Columns
	if cols["name"] == nil || cols["name"].Category != "name" {
		t.Errorf("pilot_applications.name not found as a name: %+v", cols["name"])
	}
	if cols["email"] == nil {
		t.Error("pilot_applications.email not found")
	}
	if p := res.Map.Tables["plans"]; p != nil && p.Columns["name"] != nil {
		t.Error("plans.name is not a person's name")
	}
}

// Indian ID columns are found by name, including text columns named like keys
// (voter_id, upi_id, email_id). A key-like name counts only when the values confirm
// it, or for IDs found by name alone (voter_id), so email_template_id and
// upi_transaction_id stay keys, as do integer *_id columns. All values are made up.
func TestIndianIDColumns(t *testing.T) {
	ctx := context.Background()
	conn, err := db.Open("sqlite://"+filepath.ToSlash(filepath.Join(t.TempDir(), "ids.db")), "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, email_id TEXT, upi_id TEXT, voter_id TEXT,
			passport_no TEXT, dl_number TEXT, gstin TEXT, plan_id INTEGER, referrer_id TEXT,
			email_template_id TEXT, upi_transaction_id TEXT)`,
		`INSERT INTO users (email_id, upi_id, voter_id, passport_no, dl_number, gstin, plan_id, referrer_id,
			email_template_id, upi_transaction_id)
			VALUES ('asha@example.in', 'asha@okaxis', 'voter-test-1', 'passport-test-1', 'dl-test-1',
			'27NPPTW5056L5Z9', 1, 'ref-test-1', 'tmpl-welcome-v2', '000000000042')`,
		`CREATE TABLE bank_details (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id),
			account_number TEXT, ifsc TEXT, account_holder_name TEXT)`,
		`INSERT INTO bank_details (user_id, account_number, ifsc, account_holder_name)
			VALUES (1, '000000000001', 'TEST0000001', 'Asha Rao')`,
	} {
		if _, err := conn.DB.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Run(ctx, conn, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"users.email_id":                   "email",
		"users.upi_id":                     "upi_id",
		"users.voter_id":                   "voter_id",
		"users.passport_no":                "passport",
		"users.dl_number":                  "driving_licence",
		"users.gstin":                      "gstin",
		"bank_details.account_number":      "bank_account",
		"bank_details.account_holder_name": "name",
	}
	got := map[string]string{}
	for tn, tb := range res.Map.Tables {
		for cn, c := range tb.Columns {
			got[tn+"."+cn] = c.Category
		}
	}
	for k, cat := range want {
		if got[k] != cat {
			t.Errorf("%s: category %q, want %q", k, got[k], cat)
		}
	}
	for _, k := range []string{"users.plan_id", "users.referrer_id", "users.email_template_id",
		"users.upi_transaction_id", "bank_details.ifsc"} {
		if c, ok := got[k]; ok {
			t.Errorf("%s reported as %q, want not personal data", k, c)
		}
	}
}
