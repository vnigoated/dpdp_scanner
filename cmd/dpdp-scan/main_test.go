package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/vnigoated/dpdp_scanner/datamap"
	"github.com/vnigoated/dpdp_scanner/db"
	"github.com/vnigoated/dpdp_scanner/demo"
	"github.com/vnigoated/dpdp_scanner/report"
)

// The scan summary must count the same tables as the readiness report: tables that
// hold personal data, not every table in the map. The map also lists tables that hold
// none but whose rows belong to the user (order_items in the demo shop).
func TestScanSummaryCountsTablesWithPersonalData(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dsn := "sqlite://" + filepath.ToSlash(filepath.Join(dir, "shop.db"))
	conn, err := db.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := demo.Create(ctx, conn, true); err != nil {
		t.Fatal(err)
	}

	mapPath := filepath.Join(dir, "datamap.yaml")
	out := captureStdout(t, func() error {
		return cmdScan(ctx, []string{"--dsn", dsn, "--out", mapPath})
	})

	m, err := datamap.Load(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := conn.Tables(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := report.Build(m, tables, nil)
	if len(m.Tables) <= r.PersonalTables {
		t.Fatalf("every table in the demo map holds personal data (%d tables), so this test cannot tell the two counts apart", len(m.Tables))
	}

	got := regexp.MustCompile(`(\d+) personal-data columns in (\d+) tables`).FindStringSubmatch(out)
	if got == nil {
		t.Fatalf("no summary line in the scan output:\n%s", out)
	}
	if got[1] != strconv.Itoa(r.PersonalColumns) || got[2] != strconv.Itoa(r.PersonalTables) {
		t.Errorf("scan says %s columns in %s tables; the report says %d columns in %d tables",
			got[1], got[2], r.PersonalColumns, r.PersonalTables)
	}
}

// captureStdout runs f and returns what it printed to os.Stdout.
func captureStdout(t *testing.T, f func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	ferr := f()
	w.Close()
	out := <-done
	if ferr != nil {
		t.Fatalf("%v\noutput:\n%s", ferr, out)
	}
	return out
}
