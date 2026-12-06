# dpdp-scan

**Find personal data in your Postgres in 5 minutes, without it leaving your machine.**

`dpdp-scan` scans a Postgres, MySQL or SQLite database, finds where personal data
lives (including Indian identifiers like PAN, Aadhaar and UPI IDs), works out how
every table links back to a user, and writes:

- **`datamap.yaml`**: a reviewable map of personal data per table and column
- **a readiness report**: one HTML page for your CTO or founder, showing what an
  erasure request would miss, where government IDs sit, and what to fix before the
  DPDP Rules' main obligations apply (13 May 2027)

It only reads. Sampled values are checked in memory and thrown away: they are never
stored, printed or sent anywhere. No account, no network calls, no telemetry.

[See a sample report (PDF)](docs/sample-readiness-report.pdf), made from fake demo data.
The tool itself writes HTML, which you can print to PDF from any browser.

## Install

Download a binary for Linux, macOS or Windows from
[Releases](https://github.com/vnigoated/dpdp_scanner/releases), or build from source
(Go 1.26+):

```sh
go install github.com/vnigoated/dpdp_scanner/cmd/dpdp-scan@latest
```

## Try it on fake data first

```sh
dpdp-scan demo-db                       # creates demo.db: a fake Indian D2C shop
dpdp-scan report --dsn sqlite://demo.db # writes dpdp-readiness-report.html
```

## Run it on your database

**Easiest: point it at your app's `.env` file.** It already holds the connection, so you
don't type a password:

```sh
cd my-app
dpdp-scan report --env-file .env
```

It uses `DATABASE_URL` (or `DIRECT_URL`, `POSTGRES_URL`, `MYSQL_URL` and similar), or
separate `DB_HOST` / `DB_USER` / `DB_PASSWORD` / `DB_NAME` variables (Laravel, Django,
`PG*`, `MYSQL_*`). It prints only the variable names it used. Settings meant for your app's
own library, such as Prisma's `?schema=`, `?pgbouncer=true` or `?connection_limit=`, are
handled; `mysql2://` and `mariadb://` URLs work too.

Your app's own database user can usually write. For production, prefer a **read-only**
user (dpdp-scan only reads either way). Put its connection string in `DPDP_DSN` so the
password stays out of your shell history:

```sh
export DPDP_DSN="postgres://readonly:...@db.internal:5432/app?sslmode=require"
# or:  mysql://readonly:...@db.internal:3306/app

dpdp-scan report                 # one-step readiness report
dpdp-scan scan                   # write datamap.yaml for review
dpdp-scan report --map datamap.yaml   # report from your reviewed map
dpdp-scan map check              # validate the map against the database
```

Useful flags: `--schema` (Postgres schema, default `public`), `--sample` (rows sampled
per column, default 200), `--subject-table` / `--subject-key` (if the user table is
not guessed correctly), `--json report.json`.

## Use it with Claude

This repo is also a Claude Code plugin marketplace. The `vilopa-dpdp` plugin adds a
`dpdp-check` skill: ask Claude "is our database ready for DPDP?" and it runs dpdp-scan,
explains the report in plain words, helps you review `datamap.yaml`, and suggests fixes in
your code. With no database access it reviews your schema and migration files instead
(Prisma, Drizzle, Django, Rails, SQL migrations and others).

```
/plugin install vilopa-dpdp --marketplace vnigoated/dpdp_scanner
```

On older Claude Code versions:

```
/plugin marketplace add vnigoated/dpdp_scanner
/plugin install vilopa-dpdp@vilopa
```

Then ask in plain words, or run `/vilopa-dpdp:dpdp-check`. The skill never asks for or stores
database passwords: if your database needs one, it gives you the commands to run in your own
terminal and reads only the output files, which hold table and column names and counts, never
values. The skill is in [`plugins/vilopa-dpdp`](plugins/vilopa-dpdp).

## What it detects

| Category | How |
|---|---|
| Email addresses | value pattern |
| Indian mobile numbers | `+91` / `0` prefix, 10 digits starting 6–9 |
| PAN | `AAAAA9999A` with a valid holder-type letter |
| Aadhaar-like numbers | 12 digits **plus Verhoeff checksum** (cuts false positives) |
| UPI IDs | `name@handle` (no dot after `@`, unlike email) |
| Card numbers | 13–19 digits **plus Luhn checksum** |
| GSTIN | state code + the holder's PAN + entity code, **plus the GSTIN check character** |
| Bank account, passport, voter ID (EPIC) and driving licence numbers | column names (`bank_account_number`, `account_number` in a bank table, `passport_no`, `voter_id`, `epic_no`, `dl_number`, …) |
| IP addresses | IPv4 / IPv6 |
| Names, addresses, pincodes, dates of birth, gender | column names |
| Personal data inside free text | phone, email, PAN or Aadhaar inside messages and notes |

Columns named like keys (`*_id`) are skipped, except text columns whose name says
personal data, such as `email_id`, `upi_id` or `voter_id`. Those count when their
values match (`voter_id` has no value format, so its name is enough).

It also finds the **user table** and how every other table links to it: foreign
keys, `user_id`-style columns (marked `guessed` for you to confirm), and chains such
as `order_items → orders → users`. Tables with personal data and **no** link are
flagged: an erasure request would miss them.

## The readiness report

The report marks each area **OK / Check / Gap / Can't tell**:

- Do you know where personal data is stored?
- Can you erase one person from every table that holds their data?
- Are links between tables and users reliable?
- Which government or payment identifiers do you store?
- Is personal data hidden in free text?
- Does "delete" really remove data, or only set a flag?
- Could you list affected people within hours of a breach?
- Retention, vendor copies, logs and backups, user requests: questions the
  database cannot answer, listed for your team.

It contains table names, column names and row counts only: never values, hostnames
or passwords.

## Limits

- Detection is automatic and can miss or over-match columns. Review the map.
- One database at a time. SaaS tools, logs, backups and files are not scanned.
- MongoDB, BigQuery and Snowflake are not supported yet.
- Row counts stop at 10,00,000 per table to keep scans cheap on large tables.

## Not legal advice

This is an engineering tool. It describes obligations of India's Digital Personal
Data Protection Act and Rules in plain words; confirm exact requirements with the
official text and with counsel.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described
in [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
