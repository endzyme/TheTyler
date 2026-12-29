package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrTokenAlreadyUsed = errors.New("token already used")

type DB struct {
	sql       *sql.DB
	ipTTLDays int
}

type AuthorizedEmail struct {
	ID        int64
	Email     string
	CreatedAt time.Time
}

type IPRecord struct {
	ID       int64
	Email    string
	IP       string
	AuthedAt time.Time
	Expired  bool
}

type APIKey struct {
	ID           int64
	Name         string
	KeyHash      string
	CreatedAt    time.Time
	DisabledAt   *time.Time
	LastActionAt *time.Time
}

func Open(dsn string, ipTTLDays int) (*DB, error) {
	dir := filepath.Dir(dsn)
	dirPath := dir
	if len(dirPath) > 5 && dirPath[:5] == "file:" {
		dirPath = dirPath[5:]
	}
	if dirPath != "" && dirPath != "." {
		if err := os.MkdirAll(dirPath, 0755); err != nil {
			return nil, fmt.Errorf("db: mkdir %s: %w", dirPath, err)
		}
	}

	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("db: open: %w", err)
	}

	// SQLite WAL mode works best with a single writer connection.
	sqlDB.SetMaxOpenConns(1)

	db := &DB{sql: sqlDB, ipTTLDays: ipTTLDays}
	if err := db.migrate(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("db: migrate: %w", err)
	}

	return db, nil
}

func (d *DB) Close() error {
	return d.sql.Close()
}

func (d *DB) migrate() error {
	_, err := d.sql.Exec(`
CREATE TABLE IF NOT EXISTS authorized_emails (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    created_at DATETIME NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS ip_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL,
    ip TEXT NOT NULL,
    authed_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
	disabled_at DATETIME,
	last_action_at DATETIME
);

CREATE TABLE IF NOT EXISTS used_tokens (
    token_hash TEXT PRIMARY KEY,
    used_at DATETIME NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS api_key_cidrs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    api_key_id INTEGER NOT NULL,
    cidr TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    UNIQUE(api_key_id, cidr)
);
`)
	if err != nil {
		return err
	}

	if err := d.ensureColumn("api_keys", "disabled_at", "DATETIME"); err != nil {
		return err
	}

	if err := d.ensureColumn("api_keys", "last_action_at", "DATETIME"); err != nil {
		return err
	}

	hasRevokedAt, err := d.tableHasColumn("api_keys", "revoked_at")
	if err != nil {
		return err
	}
	if hasRevokedAt {
		if _, err := d.sql.Exec(`
UPDATE api_keys
SET disabled_at = revoked_at
WHERE disabled_at IS NULL AND revoked_at IS NOT NULL
`); err != nil {
			return err
		}
	}

	if err := d.migrateIPRecords(); err != nil {
		return err
	}

	return nil
}

func (d *DB) migrateIPRecords() error {
	if err := d.ensureColumn("ip_records", "expiry_notified_at", "DATETIME"); err != nil {
		return err
	}

	// Dedupe existing rows before the unique index is created; keep the newest
	// authorization for each (email, ip) pair.
	if _, err := d.sql.Exec(`
DELETE FROM ip_records
WHERE id NOT IN (
    SELECT id FROM (
        SELECT id,
               ROW_NUMBER() OVER (
                   PARTITION BY email, ip ORDER BY authed_at DESC, id DESC
               ) AS rn
        FROM ip_records
    ) WHERE rn = 1
)`); err != nil {
		return err
	}

	if _, err := d.sql.Exec(
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_records_email_ip ON ip_records(email, ip)`,
	); err != nil {
		return err
	}

	return nil
}

func (d *DB) ensureColumn(table, name, typ string) error {
	hasColumn, err := d.tableHasColumn(table, name)
	if err != nil {
		return err
	}
	if hasColumn {
		return nil
	}

	_, err = d.sql.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, name, typ))
	return err
}

func (d *DB) tableHasColumn(table, name string) (bool, error) {
	rows, err := d.sql.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var columnName, columnType string
		var notNull int
		var dfltValue any
		var pk int
		if err := rows.Scan(&cid, &columnName, &columnType, &notNull, &dfltValue, &pk); err != nil {
			return false, err
		}
		if columnName == name {
			return true, nil
		}
	}

	if err := rows.Err(); err != nil {
		return false, err
	}

	return false, nil
}

func (d *DB) IsEmailAuthorized(ctx context.Context, email string) (bool, error) {
	var count int
	err := d.sql.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM authorized_emails WHERE email = ?`, email,
	).Scan(&count)
	return count > 0, err
}

func (d *DB) AddAuthorizedEmail(ctx context.Context, email string) error {
	_, err := d.sql.ExecContext(ctx,
		`INSERT OR IGNORE INTO authorized_emails (email) VALUES (?)`, email,
	)
	return err
}

func (d *DB) RemoveAuthorizedEmail(ctx context.Context, email string) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM authorized_emails WHERE email = ?`, email,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM ip_records WHERE email = ?`, email,
	); err != nil {
		return err
	}

	return tx.Commit()
}

func (d *DB) ListAuthorizedEmails(ctx context.Context) ([]AuthorizedEmail, error) {
	rows, err := d.sql.QueryContext(ctx,
		`SELECT id, email, created_at FROM authorized_emails ORDER BY created_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuthorizedEmail
	for rows.Next() {
		var e AuthorizedEmail
		var createdStr string
		if err := rows.Scan(&e.ID, &e.Email, &createdStr); err != nil {
			return nil, err
		}
		e.CreatedAt, _ = time.Parse("2006-01-02T15:04:05Z", createdStr)
		out = append(out, e)
	}
	return out, rows.Err()
}

// SaveIPRecord adds the record or restarts its TTL. It saves nothing and returns
// false if the email is not authorized. The check and the write are one
// statement so that a removal cannot run between them.
func (d *DB) SaveIPRecord(ctx context.Context, email, ip string) (saved bool, err error) {
	return d.execChanged(ctx, `
INSERT INTO ip_records (email, ip, authed_at, expiry_notified_at)
SELECT email, ?, strftime('%Y-%m-%dT%H:%M:%SZ','now'), NULL
FROM authorized_emails WHERE email = ?
ON CONFLICT(email, ip) DO UPDATE SET
    authed_at = excluded.authed_at,
    expiry_notified_at = NULL`,
		ip, email,
	)
}

// RefreshIPRecord restarts the TTL of an existing record. Unlike SaveIPRecord it
// never adds one, so it cannot bring back a record that was just removed. It
// returns false if there is no record or the email is not authorized.
func (d *DB) RefreshIPRecord(ctx context.Context, email, ip string) (refreshed bool, err error) {
	return d.execChanged(ctx, `
UPDATE ip_records
SET authed_at = strftime('%Y-%m-%dT%H:%M:%SZ','now'), expiry_notified_at = NULL
WHERE email = ? AND ip = ?
  AND email IN (SELECT email FROM authorized_emails)`,
		email, ip,
	)
}

// execChanged reports whether the statement changed any row.
func (d *DB) execChanged(ctx context.Context, query string, args ...any) (bool, error) {
	res, err := d.sql.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetActiveIPs skips records whose email is not authorized. None are created
// any more, but older versions could leave them behind.
func (d *DB) GetActiveIPs(ctx context.Context) ([]string, error) {
	rows, err := d.sql.QueryContext(ctx,
		fmt.Sprintf(`SELECT DISTINCT ip FROM ip_records
WHERE authed_at > strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ','now','-%d days')
  AND email IN (SELECT email FROM authorized_emails)`, d.ipTTLDays),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		ips = append(ips, ip)
	}
	return ips, rows.Err()
}

func (d *DB) GetIPRecord(ctx context.Context, email, ip string) (*IPRecord, error) {
	var r IPRecord
	var authedStr string
	err := d.sql.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT id, email, ip, authed_at,
    (authed_at <= strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ','now','-%d days')) AS expired
FROM ip_records WHERE email = ? AND ip = ?`, d.ipTTLDays),
		email, ip,
	).Scan(&r.ID, &r.Email, &r.IP, &authedStr, &r.Expired)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.AuthedAt, _ = time.Parse("2006-01-02T15:04:05Z", authedStr)
	return &r, nil
}

func (d *DB) ListIPRecords(ctx context.Context) ([]IPRecord, error) {
	rows, err := d.sql.QueryContext(ctx,
		fmt.Sprintf(`SELECT id, email, ip, authed_at,
    (authed_at <= strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ','now','-%d days')) AS expired
FROM ip_records ORDER BY authed_at DESC`, d.ipTTLDays),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []IPRecord
	for rows.Next() {
		var r IPRecord
		var authedStr string
		if err := rows.Scan(&r.ID, &r.Email, &r.IP, &authedStr, &r.Expired); err != nil {
			return nil, err
		}
		r.AuthedAt, _ = time.Parse("2006-01-02T15:04:05Z", authedStr)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) RemoveIPRecord(ctx context.Context, email, ip string) error {
	_, err := d.sql.ExecContext(ctx,
		`DELETE FROM ip_records WHERE email = ? AND ip = ?`, email, ip,
	)
	return err
}

func (d *DB) ListExpiredUnnotifiedEmails(ctx context.Context) ([]string, error) {
	rows, err := d.sql.QueryContext(ctx,
		fmt.Sprintf(`SELECT DISTINCT ip_records.email FROM ip_records
WHERE ip_records.expiry_notified_at IS NULL
  AND ip_records.authed_at <= strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ','now','-%d days')
  AND ip_records.email IN (SELECT email FROM authorized_emails)`, d.ipTTLDays),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var emails []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		emails = append(emails, e)
	}
	return emails, rows.Err()
}

// Records that have since been refreshed (and are no longer expired) are left
// untouched so they can be notified again if they lapse later.
func (d *DB) MarkExpiredNotifiedForEmail(ctx context.Context, email string) error {
	_, err := d.sql.ExecContext(ctx,
		fmt.Sprintf(`UPDATE ip_records
SET expiry_notified_at = strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ','now')
WHERE email = ?
  AND expiry_notified_at IS NULL
  AND authed_at <= strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ','now','-%d days')`, d.ipTTLDays),
		email,
	)
	return err
}

func (d *DB) MarkTokenUsed(ctx context.Context, tokenHash string) error {
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO used_tokens (token_hash) VALUES (?)`, tokenHash,
	)
	if err != nil && isUniqueConstraintErr(err) {
		return ErrTokenAlreadyUsed
	}
	return err
}

func (d *DB) IsTokenUsed(ctx context.Context, tokenHash string) (bool, error) {
	var count int
	err := d.sql.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM used_tokens WHERE token_hash = ?`, tokenHash,
	).Scan(&count)
	return count > 0, err
}

func (d *DB) DeleteExpiredTokens(ctx context.Context, olderThan time.Duration) error {
	cutoff := time.Now().Add(-olderThan).UTC().Format("2006-01-02T15:04:05Z")
	_, err := d.sql.ExecContext(ctx,
		`DELETE FROM used_tokens WHERE used_at < ?`, cutoff,
	)
	return err
}

func (d *DB) CreateAPIKey(ctx context.Context, name, keyHash string) (int64, error) {
	res, err := d.sql.ExecContext(ctx,
		`INSERT INTO api_keys (name, key_hash) VALUES (?, ?)`, name, keyHash,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *DB) ListAPIKeys(ctx context.Context) ([]APIKey, error) {
	rows, err := d.sql.QueryContext(ctx,
		`SELECT id, name, key_hash, created_at, disabled_at, last_action_at FROM api_keys ORDER BY created_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []APIKey
	for rows.Next() {
		var k APIKey
		var createdStr string
		var disabledStr *string
		var lastActionStr *string
		if err := rows.Scan(&k.ID, &k.Name, &k.KeyHash, &createdStr, &disabledStr, &lastActionStr); err != nil {
			return nil, err
		}
		k.CreatedAt, _ = time.Parse("2006-01-02T15:04:05Z", createdStr)
		if disabledStr != nil {
			t, _ := time.Parse("2006-01-02T15:04:05Z", *disabledStr)
			k.DisabledAt = &t
		}
		if lastActionStr != nil {
			t, _ := time.Parse("2006-01-02T15:04:05Z", *lastActionStr)
			k.LastActionAt = &t
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (d *DB) DisableAPIKey(ctx context.Context, id int64) error {
	_, err := d.sql.ExecContext(ctx,
		`UPDATE api_keys SET disabled_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id = ? AND disabled_at IS NULL`,
		id,
	)
	return err
}

func (d *DB) EnableAPIKey(ctx context.Context, id int64) error {
	_, err := d.sql.ExecContext(ctx,
		`UPDATE api_keys SET disabled_at = NULL WHERE id = ? AND disabled_at IS NOT NULL`,
		id,
	)
	return err
}

func (d *DB) DeleteDisabledAPIKey(ctx context.Context, id int64) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`DELETE FROM api_keys WHERE id = ? AND disabled_at IS NOT NULL`, id,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM api_key_cidrs WHERE api_key_id = ?`, id,
		); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (d *DB) AddAPIKeyCIDR(ctx context.Context, keyID int64, cidr string) error {
	_, err := d.sql.ExecContext(ctx,
		`INSERT OR IGNORE INTO api_key_cidrs (api_key_id, cidr) VALUES (?, ?)`,
		keyID, cidr,
	)
	return err
}

func (d *DB) RemoveAPIKeyCIDR(ctx context.Context, keyID int64, cidr string) error {
	_, err := d.sql.ExecContext(ctx,
		`DELETE FROM api_key_cidrs WHERE api_key_id = ? AND cidr = ?`,
		keyID, cidr,
	)
	return err
}

func (d *DB) ListAPIKeyCIDRsByKeyID(ctx context.Context) (map[int64][]string, error) {
	rows, err := d.sql.QueryContext(ctx,
		`SELECT api_key_id, cidr FROM api_key_cidrs ORDER BY cidr`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[int64][]string{}
	for rows.Next() {
		var keyID int64
		var cidr string
		if err := rows.Scan(&keyID, &cidr); err != nil {
			return nil, err
		}
		out[keyID] = append(out[keyID], cidr)
	}
	return out, rows.Err()
}

func (d *DB) ListCIDRsForKeyHash(ctx context.Context, keyHash string) ([]string, error) {
	rows, err := d.sql.QueryContext(ctx,
		`SELECT c.cidr FROM api_key_cidrs c
JOIN api_keys k ON k.id = c.api_key_id
WHERE k.key_hash = ? AND k.disabled_at IS NULL
ORDER BY c.cidr`,
		keyHash,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var cidrs []string
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			return nil, err
		}
		cidrs = append(cidrs, cidr)
	}
	return cidrs, rows.Err()
}

func (d *DB) GetAPIKeyHash(ctx context.Context, id int64) (string, error) {
	var hash string
	err := d.sql.QueryRowContext(ctx,
		`SELECT key_hash FROM api_keys WHERE id = ?`, id,
	).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return hash, err
}

func (d *DB) MarkAPIKeyActivityByHash(ctx context.Context, keyHash string) error {
	_, err := d.sql.ExecContext(ctx,
		`UPDATE api_keys SET last_action_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE key_hash = ?`,
		keyHash,
	)
	return err
}

func (d *DB) ListActiveKeyHashes(ctx context.Context) ([]string, error) {
	rows, err := d.sql.QueryContext(ctx,
		`SELECT key_hash FROM api_keys WHERE disabled_at IS NULL`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hashes []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		hashes = append(hashes, h)
	}
	return hashes, rows.Err()
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed") ||
		strings.Contains(err.Error(), "unique constraint")
}
