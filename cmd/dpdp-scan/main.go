// Command dpdp-scan finds personal data in a Postgres, MySQL or SQLite database
// and writes a data map and a DPDP engineering readiness report.
//
// It only reads. Sampled values are checked in memory and never stored,
// printed or sent anywhere.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/vnigoated/dpdp_scanner/datamap"
	"github.com/vnigoated/dpdp_scanner/db"
	"github.com/vnigoated/dpdp_scanner/demo"
	"github.com/vnigoated/dpdp_scanner/report"
	"github.com/vnigoated/dpdp_scanner/scan"
)

// version is set at release time with -ldflags "-X main.version=v0.1.0".
var version = "dev"

const usage = `dpdp-scan: find personal data in your database, without it leaving your machine.

Usage:
  dpdp-scan scan      --dsn DSN [--out datamap.yaml] [--sample 200] [--subject-table T --subject-key K]
  dpdp-scan report    --dsn DSN [--out dpdp-readiness-report.html] [--json report.json] [--map datamap.yaml]
  dpdp-scan map check [--map datamap.yaml] [--dsn DSN]
  (every command that connects also takes --env-file .env instead of --dsn)
  dpdp-scan demo-db   [--dsn sqlite://demo.db] [--reset]
  dpdp-scan version

Easiest: point it at your app's .env file, which already holds the connection:
  dpdp-scan scan --env-file .env
It uses DATABASE_URL (or DIRECT_URL, POSTGRES_URL, MYSQL_URL...) or DB_HOST/DB_USER/
DB_PASSWORD/DB_NAME. Prisma-style settings such as ?schema= and ?pgbouncer= are handled.

DSN formats (or set DPDP_DSN instead of --dsn, to keep passwords out of shell history):
  postgres://user:pass@host:5432/db?sslmode=disable
  mysql://user:pass@host:3306/db
  sqlite://path/to/file.db

Use a read-only database user. dpdp-scan never writes to your database
(except demo-db, which creates demo tables where you tell it to).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx := context.Background()
	var err error
	switch os.Args[1] {
	case "scan":
		err = cmdScan(ctx, os.Args[2:])
	case "report":
		err = cmdReport(ctx, os.Args[2:])
	case "map":
		if len(os.Args) < 3 || os.Args[2] != "check" {
			err = errors.New("usage: dpdp-scan map check [--map datamap.yaml] [--dsn DSN]")
			break
		}
		err = cmdMapCheck(ctx, os.Args[3:])
	case "demo-db":
		err = cmdDemo(ctx, os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("dpdp-scan", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type common struct {
	dsn, schema, mapPath, envFile string
}

func addCommon(fs *flag.FlagSet, c *common) {
	fs.StringVar(&c.dsn, "dsn", "", "database URL (or env DPDP_DSN)")
	fs.StringVar(&c.schema, "schema", "", "Postgres schema (default public)")
	fs.StringVar(&c.mapPath, "map", "datamap.yaml", "data map file")
	fs.StringVar(&c.envFile, "env-file", "", "read the database connection from this .env file (DATABASE_URL or DB_HOST/DB_USER/...)")
}

func (c *common) open() (*db.Conn, error) {
	if c.dsn == "" && c.envFile != "" {
		dsn, from, err := db.DSNFromEnvFile(c.envFile)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "Using the database connection in %s (%s).\n", c.envFile, from)
		c.dsn = dsn
	}
	if c.dsn == "" {
		c.dsn = os.Getenv("DPDP_DSN")
	}
	if c.dsn == "" {
		return nil, errors.New("no database: pass --env-file .env, --dsn, or set DPDP_DSN")
	}
	return db.Open(c.dsn, c.schema)
}

func parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(os.Stderr)
	return fs.Parse(args)
}

func scanOptions(fs *flag.FlagSet) func() scan.Options {
	sample := fs.Int("sample", 200, "rows sampled per column")
	st := fs.String("subject-table", "", "table that identifies a user (default: guessed)")
	sk := fs.String("subject-key", "", "key column of the subject table (default: its primary key)")
	return func() scan.Options {
		return scan.Options{SampleSize: *sample, SubjectTable: *st, SubjectKey: *sk}
	}
}

// ---- scan ----

func cmdScan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var c common
	addCommon(fs, &c)
	out := fs.String("out", "", "where to write the data map (default: --map)")
	force := fs.Bool("force", false, "overwrite a confirmed data map")
	opts := scanOptions(fs)
	if err := parse(fs, args); err != nil {
		return err
	}
	if *out == "" {
		*out = c.mapPath
	}
	if old, err := datamap.Load(*out); err == nil && old.Confirmed && !*force {
		return fmt.Errorf("%s is already confirmed; write elsewhere with --out, or pass --force to replace it", *out)
	}
	conn, err := c.open()
	if err != nil {
		return err
	}
	defer conn.Close()
	res, err := scan.Run(ctx, conn, opts())
	if err != nil {
		return err
	}
	if err := res.Map.Save(*out); err != nil {
		return err
	}
	m := res.Map
	fmt.Printf("Scanned %d tables, %d columns (%d values sampled, none stored).\n", res.TablesScanned, res.ColumnsSeen, res.Sampled)
	fmt.Printf("User table: %s (key %s)\n\n", m.Subject.Table, m.Subject.Key)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TABLE\tLINK\tCOLUMN\tCATEGORY\tFOUND BY\tMATCH")
	personal, personalTables := 0, 0
	for _, name := range m.TableNames() {
		t := m.Tables[name]
		link := m.Describe(name)
		if t.Link != nil && t.Link.Guessed {
			link += " (guessed)"
		}
		cols := t.ColumnNames()
		if len(cols) == 0 {
			fmt.Fprintf(w, "%s\t%s\t-\t-\t-\t-\n", name, link)
		} else {
			personalTables++
		}
		for i, cn := range cols {
			col := t.Columns[cn]
			personal++
			cat := col.Category
			if len(col.Contains) > 0 {
				cat += " (" + strings.Join(col.Contains, ", ") + ")"
			}
			tn, ln := name, link
			if i > 0 {
				tn, ln = "", ""
			}
			match := fmt.Sprintf("%.0f%%", col.Match*100)
			if col.Source == "name" {
				match = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", tn, ln, cn, cat, col.Source, match)
		}
	}
	w.Flush()
	fmt.Printf("\n%d personal-data columns in %d tables. Data map written to %s\n", personal, personalTables, *out)
	printProblems(m.Validate())
	fmt.Println("\nNext: review the map, then run: dpdp-scan report --map", *out)
	return nil
}

func printProblems(ps []datamap.Problem) {
	if len(ps) == 0 {
		return
	}
	fmt.Println()
	for _, p := range ps {
		fmt.Println(p.String())
	}
}

// ---- report ----

func cmdReport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	var c common
	addCommon(fs, &c)
	out := fs.String("out", "dpdp-readiness-report.html", "HTML report to write")
	jsonOut := fs.String("json", "", "also write the report as JSON to this file")
	opts := scanOptions(fs)
	if err := parse(fs, args); err != nil {
		return err
	}
	mapGiven := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "map" {
			mapGiven = true
		}
	})
	conn, err := c.open()
	if err != nil {
		return err
	}
	defer conn.Close()

	// Use a reviewed data map when one is given; otherwise scan now.
	var m *datamap.Map
	if mapGiven {
		if m, err = datamap.Load(c.mapPath); err != nil {
			return err
		}
		if err := scan.CheckMap(ctx, conn, m); err != nil {
			return err
		}
	} else {
		res, err := scan.Run(ctx, conn, opts())
		if err != nil {
			return err
		}
		m = res.Map
	}
	r, err := report.Collect(ctx, conn, m)
	if err != nil {
		return err
	}
	if err := writeWith(*out, r.HTML); err != nil {
		return err
	}
	if *jsonOut != "" {
		if err := writeWith(*jsonOut, r.JSON); err != nil {
			return err
		}
	}
	fmt.Println(r.Summary)
	counts := map[string]int{}
	for _, ch := range r.Checks {
		counts[ch.Status]++
	}
	fmt.Printf("Checklist: %d OK, %d to check, %d gaps, %d can't tell from the database.\n",
		counts[report.OK], counts[report.Warn], counts[report.Gap], counts[report.Unknown])
	fmt.Println("Report written to", *out)
	return nil
}

func writeWith(path string, write func(io.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ---- map check ----

func cmdMapCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("map check", flag.ContinueOnError)
	var c common
	addCommon(fs, &c)
	if err := parse(fs, args); err != nil {
		return err
	}
	b, err := os.ReadFile(c.mapPath)
	if err != nil {
		return fmt.Errorf("%w (run dpdp-scan scan first)", err)
	}
	m, err := datamap.Load(c.mapPath)
	if err != nil {
		return err
	}
	ps := m.Validate()
	printProblems(ps)
	if datamap.HasErrors(ps) {
		return errors.New("data map has errors")
	}
	order, _ := m.ProcessingOrder()
	fmt.Println("\nErase order (children before parents):")
	for i, n := range order {
		fmt.Printf("  %d. %-20s %-10s %s\n", i+1, n, m.Tables[n].Erase, m.Describe(n))
	}
	sum := sha256.Sum256(b)
	fmt.Println("\nmap sha256:", hex.EncodeToString(sum[:]))
	if c.dsn != "" || c.envFile != "" || os.Getenv("DPDP_DSN") != "" {
		conn, err := c.open()
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := scan.CheckMap(ctx, conn, m); err != nil {
			return err
		}
		fmt.Println("Database check: every mapped table and column exists.")
	}
	return nil
}

// ---- demo ----

func cmdDemo(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("demo-db", flag.ContinueOnError)
	dsn := fs.String("dsn", "sqlite://demo.db", "where to create the demo shop")
	reset := fs.Bool("reset", false, "drop existing demo tables first")
	if err := parse(fs, args); err != nil {
		return err
	}
	conn, err := db.Open(*dsn, "")
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := demo.Create(ctx, conn, *reset); err != nil {
		return err
	}
	fmt.Printf("Demo shop created with %d fake users.\nNext: dpdp-scan report --dsn %s\n", demo.Users, *dsn)
	return nil
}
