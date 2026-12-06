# Changelog

## Unreleased

- New: GSTINs are found by value, with the GSTIN check character (state code, the holder's
  PAN and entity code are checked too). Bank account, passport, voter ID (EPIC) and driving
  licence numbers are found by column name; a plain `account_number` counts only in a table
  named for banks (`bank_details`). For these four the column name decides even when the
  values look like phone or Aadhaar numbers. They are listed with the government and payment
  IDs in the report; a GSTIN is labelled but not listed, as it is public in the GST register.
- Fix: text columns named like keys were skipped, so `email_id`, `upi_id` and `voter_id`
  columns were never checked. They now count when their values match (or, for `voter_id`, by
  name). Other `*_id` columns are still treated as keys, so `email_template_id` and
  `upi_transaction_id` are not reported.

## v0.1.1 (2026-12-03)

- Fix: on Postgres, scanning as a read-only user (as recommended) found no primary or
  foreign keys, so it could not find the user table or any links. Keys are now read from
  `pg_catalog`, which shows them for every table the user can read. Scans as the owner are
  unchanged. MySQL was not affected. New test: a read-only scan must match the owner's.
- New: `--env-file .env` reads the database connection from your app's `.env`
  (`DATABASE_URL` and similar, or `DB_HOST`/`DB_USER`/`DB_PASSWORD`/`DB_NAME`). Prints only
  the variable names it used.
- Fix: connection URLs copied from apps failed to connect when they carried settings for
  the app's own library: Prisma's `?schema=` (now used as the Postgres schema),
  `?pgbouncer=true` (now uses the simple protocol, as PgBouncer needs), `?connection_limit=`,
  `?pool_timeout=`. MySQL SSL settings (`sslaccept=strict`, `ssl-mode=REQUIRED`, `ssl=true`)
  are translated; `mysql2://` and `mariadb://` URLs are accepted.
- Fix: a plain `name` column in the table that identifies a person is now reported as a
  name, whatever the table is called (found on a real `pilot_applications` table).

- Claude Code plugin `vilopa-dpdp` with the `dpdp-check` skill: runs dpdp-scan and explains
  the report, helps review `datamap.yaml`, and reviews schema and migration files when there is
  no database access. Never handles database passwords or shows personal data values.

## v0.1.0 (2026-12-02)

First public version.

- `scan`: finds personal data in Postgres, MySQL and SQLite; detects email, Indian
  mobile numbers, PAN, Aadhaar-like numbers (Verhoeff), UPI IDs, card numbers (Luhn),
  IP addresses, names, addresses, pincodes, dates of birth, gender, and personal data
  inside free text; finds the user table and how each table links to it; writes
  `datamap.yaml`
- `report`: DPDP engineering readiness report as one HTML page (and optional JSON)
- `map check`: validates a data map and checks it against the database
- `demo-db`: fake Indian D2C shop database for trying it out
