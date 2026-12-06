// Package scan builds a data map by reading the schema and sampling rows.
// It only reads. Sampled values are classified in memory and then dropped.
package scan

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vnigoated/dpdp_scanner/datamap"
	"github.com/vnigoated/dpdp_scanner/db"
	"github.com/vnigoated/dpdp_scanner/detect"
)

// Options control a scan.
type Options struct {
	SampleSize   int    // rows sampled per column (default 200)
	SubjectTable string // force the subject table instead of guessing
	SubjectKey   string // force the subject key column
}

// Result is the scan output: the proposed map and some counts for the report.
type Result struct {
	Map           *datamap.Map
	TablesScanned int
	ColumnsSeen   int
	Sampled       int
}

var subjectNames = map[string]int{
	"users": 100, "user": 95, "customers": 90, "customer": 85, "accounts": 60, "account": 55,
	"members": 70, "member": 65, "students": 70, "student": 65, "patients": 70, "patient": 65,
	"profiles": 40, "user_profiles": 40, "people": 50, "persons": 50, "subscribers": 50, "leads": 30,
}

// Run scans the database and proposes a data map.
func Run(ctx context.Context, c *db.Conn, opt Options) (*Result, error) {
	if opt.SampleSize <= 0 {
		opt.SampleSize = 200
	}
	tables, err := c.Tables(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading schema: %w", err)
	}
	res := &Result{TablesScanned: len(tables)}
	byName := map[string]*db.Table{}
	for i := range tables {
		byName[tables[i].Name] = &tables[i]
	}

	// 1. Find personal-data columns.
	found := map[string]map[string]*datamap.Column{}
	for _, t := range tables {
		keyCols := map[string]bool{}
		for _, k := range t.PrimaryKey {
			keyCols[k] = true
		}
		for _, fk := range t.ForeignKeys {
			keyCols[fk.Column] = true
		}
		for _, col := range t.Columns {
			res.ColumnsSeen++
			if keyCols[col.Name] {
				continue
			}
			// A column named like a key (plan_id) is a key, unless it holds text and its
			// name says personal data (email_id, upi_id, voter_id): then it is checked below.
			idLike := isIDName(col.Name)
			if idLike {
				if _, hinted := detect.FromColumnName(t.Name, col.Name); !hinted || !db.IsTextType(col.Type) {
					continue
				}
			}
			var samples []string
			if db.IsTextType(col.Type) || db.IsBigNumberType(col.Type) {
				samples, err = c.SampleColumn(ctx, t.Name, col.Name, opt.SampleSize)
				if err != nil {
					return nil, fmt.Errorf("sampling %s.%s: %w", t.Name, col.Name, err)
				}
				res.Sampled += len(samples)
			}
			f, ok := detect.ClassifyColumn(t.Name, col.Name, samples)
			samples = nil // values are not kept
			if !ok {
				continue
			}
			// For a key-like name, the name alone is not enough (email_template_id,
			// upi_transaction_id): the values must match, unless the ID has no value format.
			if idLike && f.Source != "values" && f.Source != "values+name" && !detect.NameOnly(f.Category) {
				continue
			}
			if found[t.Name] == nil {
				found[t.Name] = map[string]*datamap.Column{}
			}
			mc := &datamap.Column{
				Category: string(f.Category), Source: f.Source, Match: f.Match,
				Type: col.Type, Nullable: col.Nullable,
			}
			for _, cat := range f.Contains {
				mc.Contains = append(mc.Contains, string(cat))
			}
			found[t.Name][col.Name] = mc
		}
	}

	// 2. Pick the subject table (the one that identifies a user).
	subj, key, err := pickSubject(tables, found, opt)
	if err != nil {
		return nil, err
	}
	// In the table that identifies a person, a plain "name" column is that
	// person's name, whatever the table is called (e.g. pilot_applications.name).
	for _, t := range tables {
		if t.Name != subj {
			continue
		}
		for _, col := range t.Columns {
			if detect.NormalizeName(col.Name) != "name" || !db.IsTextType(col.Type) || found[subj][col.Name] != nil {
				continue
			}
			if found[subj] == nil {
				found[subj] = map[string]*datamap.Column{}
			}
			found[subj][col.Name] = &datamap.Column{
				Category: string(detect.Name), Source: "name",
				Type: col.Type, Nullable: col.Nullable,
			}
		}
	}

	// 3. Work out how every other table links to the subject.
	links := map[string]*datamap.Link{subj: {Column: key}}
	singular := strings.TrimSuffix(detect.NormalizeName(subj), "s")
	idNames := []string{singular + "_id", "user_id", "customer_id", "account_id", "member_id", "student_id", "patient_id", "profile_id"}
	for _, t := range tables {
		if t.Name == subj {
			continue
		}
		for _, fk := range t.ForeignKeys {
			if fk.RefTable == subj && fk.RefColumn == key {
				links[t.Name] = &datamap.Link{Column: fk.Column}
				break
			}
		}
		if links[t.Name] != nil {
			continue
		}
		for _, col := range t.Columns {
			if slices.Contains(idNames, detect.NormalizeName(col.Name)) && !isFKToOther(t, col.Name, subj) {
				links[t.Name] = &datamap.Link{Column: col.Name, Guessed: true}
				break
			}
		}
	}
	for pass := 0; pass < 4; pass++ {
		changed := false
		for _, t := range tables {
			if links[t.Name] != nil {
				continue
			}
			for _, fk := range t.ForeignKeys {
				if fk.RefTable != t.Name && links[fk.RefTable] != nil {
					links[t.Name] = &datamap.Link{Column: fk.Column, Parent: fk.RefTable, ParentColumn: fk.RefColumn}
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}

	// 4. Assemble the map.
	m := &datamap.Map{
		Version:     1,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Dialect:     string(c.Dialect),
		Schema:      c.Schema,
		Subject:     datamap.Subject{Table: subj, Key: key},
		Tables:      map[string]*datamap.Table{},
	}
	for _, t := range tables {
		cols := found[t.Name]
		link := links[t.Name]
		if link == nil && len(cols) == 0 {
			continue
		}
		mt := &datamap.Table{Link: link, Columns: cols, PrimaryKey: t.PrimaryKey, Erase: datamap.EraseDelete}
		switch {
		case link == nil:
			mt.Erase = datamap.EraseSkip
			mt.Note = "personal data found but no link to " + subj + " was detected; add a link or the table is not covered"
		case len(cols) == 0 && t.Name != subj:
			mt.Note = "no personal columns found; included because its rows belong to the user"
		}
		m.Tables[t.Name] = mt
	}
	res.Map = m
	return res, nil
}

func isIDName(name string) bool {
	n := detect.NormalizeName(name)
	return n == "id" || strings.HasSuffix(n, "_id") || n == "uuid"
}

func isFKToOther(t db.Table, col, subj string) bool {
	for _, fk := range t.ForeignKeys {
		if fk.Column == col && fk.RefTable != subj {
			return true
		}
	}
	return false
}

func pickSubject(tables []db.Table, found map[string]map[string]*datamap.Column, opt Options) (string, string, error) {
	if opt.SubjectTable != "" {
		for _, t := range tables {
			if t.Name != opt.SubjectTable {
				continue
			}
			key := opt.SubjectKey
			if key == "" {
				if len(t.PrimaryKey) != 1 {
					return "", "", fmt.Errorf("table %s has no single-column primary key; pass --subject-key", t.Name)
				}
				key = t.PrimaryKey[0]
			}
			if _, ok := t.Column(key); !ok {
				return "", "", fmt.Errorf("column %s.%s not found", t.Name, key)
			}
			return t.Name, key, nil
		}
		return "", "", fmt.Errorf("subject table %s not found", opt.SubjectTable)
	}

	type cand struct {
		name, key string
		score     int
	}
	var cs []cand
	for _, t := range tables {
		if len(t.PrimaryKey) != 1 || len(found[t.Name]) == 0 {
			continue
		}
		score := subjectNames[detect.NormalizeName(t.Name)] + 10*len(found[t.Name])
		for _, c := range found[t.Name] {
			if c.Category == string(detect.Email) || c.Category == string(detect.Phone) {
				score += 20
				break
			}
		}
		// Being pointed at by other tables is a sign of a central table.
		for _, o := range tables {
			for _, fk := range o.ForeignKeys {
				if fk.RefTable == t.Name {
					score += 5
				}
			}
		}
		cs = append(cs, cand{t.Name, t.PrimaryKey[0], score})
	}
	if len(cs) == 0 {
		return "", "", fmt.Errorf("could not find a user table; pass --subject-table and --subject-key")
	}
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].score != cs[j].score {
			return cs[i].score > cs[j].score
		}
		return cs[i].name < cs[j].name
	})
	return cs[0].name, cs[0].key, nil
}
