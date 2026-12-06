// Package report turns a scan into a DPDP engineering readiness report.
//
// The report holds table names, column names, categories and row counts only:
// never values, hostnames or credentials. It describes obligations in plain
// words and deliberately quotes no rule numbers or penalties (those must be
// checked against the Gazette text first). It is not legal advice.
package report

import (
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/vnigoated/dpdp_scanner/datamap"
	"github.com/vnigoated/dpdp_scanner/db"
	"github.com/vnigoated/dpdp_scanner/detect"
)

// Status of one checklist item.
const (
	OK      = "ok"
	Warn    = "warn"
	Gap     = "gap"
	Unknown = "unknown"
)

// Report is everything the readiness page shows.
type Report struct {
	GeneratedAt     string          `json:"generated_at"`
	Dialect         string          `json:"dialect"`
	Schema          string          `json:"schema,omitempty"`
	Subject         datamap.Subject `json:"subject"`
	SubjectRows     int64           `json:"subject_rows"`
	TablesScanned   int             `json:"tables_scanned"`
	PersonalTables  int             `json:"personal_tables"`
	PersonalColumns int             `json:"personal_columns"`
	CoveredColumns  int             `json:"covered_columns"` // in tables linked to the user
	CoveragePct     int             `json:"coverage_pct"`
	Categories      []CategoryCount `json:"categories"`
	HighRisk        []ColumnRef     `json:"high_risk"`
	FreeText        []ColumnRef     `json:"free_text"`
	Linked          []TableRef      `json:"linked"`
	NotLinked       []TableRef      `json:"not_linked"`
	Guessed         []TableRef      `json:"guessed"`
	SoftDelete      []ColumnRef     `json:"soft_delete"`
	Checks          []Check         `json:"checks"`
	Summary         string          `json:"summary"`
}

// CategoryCount is how often one kind of personal data was found.
type CategoryCount struct {
	Category string   `json:"category"`
	Label    string   `json:"label"`
	Columns  int      `json:"columns"`
	Tables   []string `json:"tables"`
}

// ColumnRef points at one column.
type ColumnRef struct {
	Table    string   `json:"table"`
	Column   string   `json:"column"`
	Category string   `json:"category,omitempty"`
	Label    string   `json:"label,omitempty"`
	Contains []string `json:"contains,omitempty"`
	Rows     int64    `json:"rows"`
	Linked   bool     `json:"linked"`
}

// TableRef points at one table.
type TableRef struct {
	Table   string   `json:"table"`
	How     string   `json:"how,omitempty"`
	Columns []string `json:"columns,omitempty"`
	Rows    int64    `json:"rows"`
}

// Check is one item of the readiness checklist.
type Check struct {
	Area     string `json:"area"`
	Question string `json:"question"`
	Status   string `json:"status"`
	Finding  string `json:"finding"`
	Next     string `json:"next"`
}

// Labels are plain-language names for categories.
var Labels = map[string]string{
	string(detect.Email):    "Email addresses",
	string(detect.Phone):    "Phone numbers",
	string(detect.PAN):      "PAN",
	string(detect.Aadhaar):  "Aadhaar numbers",
	string(detect.UPI):      "UPI IDs",
	string(detect.Card):     "Card numbers",
	string(detect.IP):       "IP addresses",
	string(detect.Name):     "Names",
	string(detect.Address):  "Addresses",
	string(detect.Pincode):  "Pincodes",
	string(detect.DOB):      "Dates of birth",
	string(detect.Gender):   "Gender",
	string(detect.FreeText): "Personal data inside free text",

	string(detect.GSTIN):          "GSTIN",
	string(detect.BankAccount):    "Bank account numbers",
	string(detect.Passport):       "Passport numbers",
	string(detect.VoterID):        "Voter ID (EPIC) numbers",
	string(detect.DrivingLicence): "Driving licence numbers",
}

func label(c string) string {
	if l, ok := Labels[c]; ok {
		return l
	}
	return c
}

// highRisk are government and payment IDs. A GSTIN is not listed: it is published in
// the GST register.
var highRisk = map[string]bool{
	string(detect.Aadhaar):        true,
	string(detect.PAN):            true,
	string(detect.Card):           true,
	string(detect.UPI):            true,
	string(detect.BankAccount):    true,
	string(detect.Passport):       true,
	string(detect.VoterID):        true,
	string(detect.DrivingLicence): true,
}

var softDeleteName = regexp.MustCompile(`^(deleted_at|deleted_on|deleted|is_deleted|is_active|archived_at|is_archived|removed_at|disabled_at)$`)

// Build computes the report from a data map, the schema and row counts
// (rows may be missing a table; it then shows as 0).
func Build(m *datamap.Map, tables []db.Table, rows map[string]int64) *Report {
	r := &Report{
		GeneratedAt:   time.Now().UTC().Format("2 Jan 2006, 15:04 UTC"),
		Dialect:       m.Dialect,
		Schema:        m.Schema,
		Subject:       m.Subject,
		SubjectRows:   rows[m.Subject.Table],
		TablesScanned: len(tables),
	}
	cats := map[string]*CategoryCount{}
	for _, name := range m.TableNames() {
		t := m.Tables[name]
		linked := t.Link != nil
		cols := t.ColumnNames()
		if len(cols) > 0 {
			r.PersonalTables++
		}
		ref := TableRef{Table: name, How: m.Describe(name), Columns: cols, Rows: rows[name]}
		switch {
		case !linked && len(cols) > 0:
			r.NotLinked = append(r.NotLinked, ref)
		case linked:
			r.Linked = append(r.Linked, ref)
			if t.Link.Guessed {
				r.Guessed = append(r.Guessed, ref)
			}
		}
		for _, cn := range cols {
			c := t.Columns[cn]
			r.PersonalColumns++
			if linked {
				r.CoveredColumns++
			}
			cc := cats[c.Category]
			if cc == nil {
				cc = &CategoryCount{Category: c.Category, Label: label(c.Category)}
				cats[c.Category] = cc
			}
			cc.Columns++
			if len(cc.Tables) == 0 || cc.Tables[len(cc.Tables)-1] != name {
				cc.Tables = append(cc.Tables, name)
			}
			col := ColumnRef{Table: name, Column: cn, Category: c.Category, Label: label(c.Category), Rows: rows[name], Linked: linked}
			if highRisk[c.Category] {
				r.HighRisk = append(r.HighRisk, col)
			}
			if c.Category == string(detect.FreeText) {
				for _, x := range c.Contains {
					col.Contains = append(col.Contains, label(x))
				}
				r.FreeText = append(r.FreeText, col)
			}
		}
	}
	for _, cc := range cats {
		r.Categories = append(r.Categories, *cc)
	}
	sort.Slice(r.Categories, func(i, j int) bool {
		if r.Categories[i].Columns != r.Categories[j].Columns {
			return r.Categories[i].Columns > r.Categories[j].Columns
		}
		return r.Categories[i].Label < r.Categories[j].Label
	})
	if r.PersonalColumns > 0 {
		r.CoveragePct = r.CoveredColumns * 100 / r.PersonalColumns
	}

	// Soft-delete markers on tables with personal data: "deleted" rows still hold it.
	for _, t := range tables {
		mt := m.Tables[t.Name]
		if mt == nil || len(mt.Columns) == 0 {
			continue
		}
		for _, c := range t.Columns {
			if softDeleteName.MatchString(detect.NormalizeName(c.Name)) {
				r.SoftDelete = append(r.SoftDelete, ColumnRef{Table: t.Name, Column: c.Name, Rows: rows[t.Name]})
			}
		}
	}

	r.Checks = checks(r)
	r.Summary = summary(r)
	return r
}

func tableNames(ts []TableRef) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Table
	}
	return out
}

func checks(r *Report) []Check {
	var cs []Check
	add := func(area, q, status, finding, next string) {
		cs = append(cs, Check{area, q, status, finding, next})
	}

	// 1. Knowing where personal data lives.
	if r.PersonalColumns > 0 {
		add("Data map", "Do you know where personal data is stored in this database?", OK,
			plural(r.PersonalColumns, "personal-data column")+" found in "+plural(r.PersonalTables, "table")+".",
			"Review the data map with the engineer who owns each table; remove false matches and add anything missed.")
	} else {
		add("Data map", "Do you know where personal data is stored in this database?", Unknown,
			"No personal data was detected. Either there is none here, or it is stored in a form the scanner does not recognise.",
			"Check a few tables by hand, and scan the other databases you run.")
	}

	// 2. Erasing one person everywhere.
	switch {
	case r.PersonalColumns == 0:
	case len(r.NotLinked) == 0:
		add("Erasure", "Can you erase one person's data from every table that holds it?", OK,
			"Every table with personal data links back to "+r.Subject.Table+", so one person's rows can be found everywhere.",
			"Run a dry-run erasure for a test user in staging and check the result.")
	default:
		add("Erasure", "Can you erase one person's data from every table that holds it?", Gap,
			plural(len(r.NotLinked), "table")+" with personal data "+isAre(len(r.NotLinked))+" not linked to "+r.Subject.Table+": "+joinMax(tableNames(r.NotLinked), 6)+". A request to erase one person would miss them.",
			"Add a user key to these tables, or record why they cannot hold a specific person's data.")
	}

	// 3. Confidence in links.
	if len(r.Guessed) > 0 {
		add("Erasure", "Are the links between tables and users reliable?", Warn,
			plural(len(r.Guessed), "table")+" "+isAre(len(r.Guessed))+" linked only by column name, not a foreign key: "+joinMax(tableNames(r.Guessed), 6)+".",
			"Confirm each link with the table owner, or add a foreign key.")
	}

	// 4. Sensitive identifiers.
	if len(r.HighRisk) > 0 {
		var names []string
		for _, c := range r.HighRisk {
			names = append(names, c.Table+"."+c.Column+" ("+c.Label+")")
		}
		add("Minimisation", "Do you store government IDs or payment identifiers?", Warn,
			"Found: "+joinMax(names, 6)+".",
			"Check you need each one. Aadhaar numbers in particular have their own legal restrictions; confirm with counsel whether you may store them, and mask or tokenise where you can.")
	}

	// 5. Free text.
	if len(r.FreeText) > 0 {
		var names []string
		for _, c := range r.FreeText {
			names = append(names, c.Table+"."+c.Column)
		}
		add("Erasure", "Is personal data hidden in free text (messages, notes)?", Warn,
			"Phone numbers, emails or IDs appear inside "+joinMax(names, 6)+".",
			"Include these columns in erasure and exports; they are easy to forget.")
	}

	// 6. Soft deletes.
	if len(r.SoftDelete) > 0 {
		var names []string
		for _, c := range r.SoftDelete {
			names = append(names, c.Table+"."+c.Column)
		}
		add("Erasure", "Does \"delete\" really remove the data?", Warn,
			"Soft-delete markers found ("+joinMax(names, 6)+"). Rows marked deleted usually still hold the personal data.",
			"When a user asks for erasure, overwrite or remove the personal columns too, not only the marker.")
	}

	// 7. Breach response.
	switch {
	case r.PersonalColumns == 0:
	case len(r.NotLinked) == 0:
		add("Breach", "If this database leaked, could you list the affected people within hours?", OK,
			"Yes for this database: every personal-data table links to "+r.Subject.Table+".",
			"Write a 72-hour breach runbook: who decides, who notifies users and the Data Protection Board, and the query that lists affected users.")
	default:
		add("Breach", "If this database leaked, could you list the affected people within hours?", Gap,
			"Only partly: unlinked tables ("+joinMax(tableNames(r.NotLinked), 4)+") hold personal data you could not tie to a person quickly.",
			"Link those tables to users, then write a 72-hour breach runbook.")
	}

	// 8–11. Things a database scan cannot see.
	add("Retention", "Is personal data deleted when its purpose ends?", Unknown,
		"Retention periods cannot be seen from the database schema.",
		"Write down how long each kind of data is kept and why; schedule deletion for the rest.")
	add("Vendors", "Are copies in SaaS tools (CRM, email, analytics, payments) erased too?", Unknown,
		"This scan covers one database only.",
		"List every tool that receives user data and how to delete a person in each.")
	add("Logs & backups", "Are access logs kept for audit, and do backups expire on a schedule?", Unknown,
		"Logs and backups are outside this scan.",
		"Decide log retention and backup expiry, and document them.")
	add("User requests", "Can users ask to access, correct or erase their data, with a published timeline?", Unknown,
		"Request handling cannot be seen from the database.",
		"Publish a rights-request page or contact, and track each request to completion with proof.")
	return cs
}

func summary(r *Report) string {
	if r.PersonalColumns == 0 {
		return "No personal data was detected in this database."
	}
	s := "Personal data found in " + plural(r.PersonalTables, "table") + " (" + plural(r.PersonalColumns, "column") + "). "
	if len(r.NotLinked) == 0 {
		s += "Every one of them links back to " + r.Subject.Table + ", so per-person erasure is possible from this database."
	} else {
		s += itoa(r.CoveragePct) + "% of personal-data columns can be traced to a person; " +
			plural(len(r.NotLinked), "table") + " cannot, and would be missed by an erasure request."
	}
	return s
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return itoa(n) + " " + word + "s"
}

func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func itoa(n int) string { return strconv.Itoa(n) }

func joinMax(xs []string, max int) string {
	if len(xs) <= max {
		return joinComma(xs)
	}
	return joinComma(xs[:max]) + " and " + itoa(len(xs)-max) + " more"
}

func joinComma(xs []string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}
