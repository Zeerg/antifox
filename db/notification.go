package db

import (
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"antifox/notify"
)

// db/notification_delivery.go。
//
//

var ErrNotificationChannelNotFound = errors.New("notification channel not found")

const (
	NotifyStatePending = "pending"
	NotifyStateSending = "sending"
	NotifyStateSent    = "sent"
	NotifyStateFailed  = "failed"
	NotifyStateSkipped = "skipped"
)

const (
	NotifyModeRealtime = "realtime"
	NotifyModeDigest   = "digest"
)

// SetNotificationKeyring installs the external keyring before notification APIs
// or the dispatcher start. Configuration saves fail closed without it.
func (d *DB) SetNotificationKeyring(keys *notify.Keyring) { d.notifyKeys = keys }

// HasSealedNotificationChannels reports whether any retained channel needs an
// existing keyring. It lets startup fail closed instead of generating a new key
// identity that would make those credentials undecryptable.
func (d *DB) HasSealedNotificationChannels() (bool, error) {
	var sealed bool
	err := d.QueryRow(`SELECT EXISTS(
		SELECT 1 FROM notification_channels WHERE strpos(config::text, 'afenc1:') > 0
	)`).Scan(&sealed)
	return sealed, err
}

// OpenNotificationConfig decrypts credentials for an adapter or masked API DTO.
func (d *DB) OpenNotificationConfig(kind string, cfg map[string]any) (map[string]any, error) {
	if d.notifyKeys == nil {
		return nil, errors.New("notification encryption keyring is not configured")
	}
	opened, _, err := d.notifyKeys.OpenConfig(kind, cfg)
	return opened, err
}

func (d *DB) protectNotificationConfig(kind string, raw json.RawMessage) (json.RawMessage, error) {
	if d.notifyKeys == nil {
		return nil, errors.New("notification encryption keyring is not configured")
	}
	var cfg map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("decode notification channel config: %w", err)
		}
	}
	protected, err := d.notifyKeys.ProtectConfig(kind, cfg)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(protected)
	if err != nil {
		return nil, fmt.Errorf("encode protected notification config: %w", err)
	}
	return encoded, nil
}

func (d *DB) openNotificationChannel(ch *NotificationChannel) error {
	var cfg map[string]any
	if len(ch.Config) > 0 {
		if err := json.Unmarshal(ch.Config, &cfg); err != nil {
			return fmt.Errorf("decode notification channel %d config: %w", ch.ID, err)
		}
	}
	opened, err := d.OpenNotificationConfig(ch.Kind, cfg)
	if err != nil {
		return err
	}
	ch.Config, err = json.Marshal(opened)
	return err
}

// ResealNotificationChannels migrates legacy plaintext values and ciphertexts
// from retired key versions. Read paths still accept legacy values if this
// best-effort startup migration cannot complete.
func (d *DB) ResealNotificationChannels(ctx context.Context) error {
	if d.notifyKeys == nil {
		return errors.New("notification encryption keyring is not configured")
	}
	rows, err := d.QueryContext(ctx, `SELECT id,kind,config FROM notification_channels ORDER BY id`)
	if err != nil {
		return err
	}
	type row struct {
		id   int64
		kind string
		raw  json.RawMessage
	}
	var channels []row
	for rows.Next() {
		var item row
		if err := rows.Scan(&item.id, &item.kind, &item.raw); err != nil {
			rows.Close()
			return err
		}
		channels = append(channels, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range channels {
		var cfg map[string]any
		if err := json.Unmarshal(item.raw, &cfg); err != nil {
			return fmt.Errorf("decode notification channel %d for reseal: %w", item.id, err)
		}
		_, reseal, err := d.notifyKeys.OpenConfig(item.kind, cfg)
		if err != nil {
			return fmt.Errorf("open notification channel %d for reseal: %w", item.id, err)
		}
		if !reseal {
			continue
		}
		protected, err := d.protectNotificationConfig(item.kind, item.raw)
		if err != nil {
			return fmt.Errorf("reseal notification channel %d: %w", item.id, err)
		}
		if _, err := d.ExecContext(ctx, `UPDATE notification_channels SET config=$2 WHERE id=$1`, item.id, string(protected)); err != nil {
			return fmt.Errorf("store resealed notification channel %d: %w", item.id, err)
		}
	}
	return nil
}

func ValidNotifyMode(m string) bool {
	return m == NotifyModeRealtime || m == NotifyModeDigest
}

type NotificationChannel struct {
	ID         int64           `json:"id"`
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	Mode       string          `json:"mode"`
	Config     json.RawMessage `json:"config"`
	Filter     json.RawMessage `json:"filter"`
	Enabled    *bool           `json:"enabled,omitempty"`
	RatePerMin int             `json:"rate_per_min"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
	// ConfigError is set when the channel's stored credentials cannot be
	// decrypted. List operations keep other channels usable.
	ConfigError string `json:"config_error,omitempty"`
}

func (c *NotificationChannel) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

type NotificationEvent struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	FindingID int64           `json:"finding_id"`
	Snapshot  json.RawMessage `json:"snapshot"`
	CreatedAt time.Time       `json:"created_at"`
}

const notificationChannelCols = `id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at`

func scanNotificationChannel(sc interface{ Scan(...any) error }) (*NotificationChannel, error) {
	var c NotificationChannel
	var enabled bool
	if err := sc.Scan(&c.ID, &c.Name, &c.Kind, &enabled, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Enabled = &enabled
	return &c, nil
}

func (d *DB) ListNotificationChannels(ctx context.Context) ([]*NotificationChannel, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels
ORDER BY enabled DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		c, err := scanNotificationChannel(rows)
		if err != nil {
			return nil, err
		}
		if err := d.openNotificationChannel(c); err != nil {
			c.ConfigError = err.Error()
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d *DB) NotificationChannelByID(ctx context.Context, id int64) (*NotificationChannel, error) {
	row := d.QueryRowContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE id=$1`, id)
	c, err := scanNotificationChannel(row)
	if err == sql.ErrNoRows {
		return nil, ErrNotificationChannelNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := d.openNotificationChannel(c); err != nil {
		c.ConfigError = err.Error()
	}
	return c, nil
}

func (d *DB) SaveNotificationChannel(ctx context.Context, c *NotificationChannel) (int64, error) {
	if c.Mode == "" {
		c.Mode = NotifyModeRealtime
	}
	//
	//
	if c.RatePerMin < 0 {
		return 0, errors.New("rate limit cannot be negative")
	}
	if c.Config == nil {
		c.Config = json.RawMessage(`{}`)
	}
	if c.Filter == nil {
		c.Filter = json.RawMessage(`{}`)
	}
	protected, err := d.protectNotificationConfig(c.Kind, c.Config)
	if err != nil {
		return 0, err
	}
	c.Config = protected
	enabled := c.IsEnabled()

	if c.ID == 0 {
		var id int64
		err := d.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin).Scan(&id)
		return id, err
	}
	res, err := d.ExecContext(ctx, `UPDATE notification_channels
SET name=$2, kind=$3, enabled=$4, config=$5, mode=$6, filter=$7, rate_per_min=$8
WHERE id=$1`,
		c.ID, c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotificationChannelNotFound
	}
	return c.ID, nil
}

func (d *DB) SetNotificationChannelEnabled(ctx context.Context, id int64, enabled bool) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin notification channel toggle: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	res, err := tx.ExecContext(ctx, `UPDATE notification_channels SET enabled=$2 WHERE id=$1`, id, enabled)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotificationChannelNotFound
	}
	if !enabled {
		if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$2, last_error=$3
WHERE channel_id=$1 AND state IN ($4,$5)`,
			id, NotifyStateSkipped, "channel disabled", NotifyStatePending, NotifyStateSending); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) DeleteNotificationChannel(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotificationChannelNotFound
	}
	return nil
}

func RecordNotificationEventTx(ctx context.Context, tx *sql.Tx, kind string, findingID int64, snap notify.Snapshot) bool {
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[notify] failed to serialize push event finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT notify_event`); err != nil {
		log.Printf("[notify] failed to create savepoint finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3)`,
		kind, findingID, string(raw)); err != nil {
		log.Printf("[notify] failed to write push event finding=%d (finding record unaffected): %v", findingID, err)
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT notify_event`); rbErr != nil {
			log.Printf("[notify] failed to roll back to savepoint finding=%d: %v", findingID, rbErr)
		}
		return false
	}
	_, _ = tx.ExecContext(ctx, `RELEASE SAVEPOINT notify_event`)
	return true
}

func (d *DB) AddNotificationEvent(ctx context.Context, kind string, findingID int64, snap notify.Snapshot) (int64, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0, fmt.Errorf("encode notification event snapshot: %w", err)
	}
	var id int64
	err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3) RETURNING id`,
		kind, findingID, string(raw)).Scan(&id)
	return id, err
}

func notificationFilterDigest(raw []byte) string {
	sum := md5.Sum(raw)
	return hex.EncodeToString(sum[:])
}

// FanOutPendingEvents evaluates each enabled channel independently. Per-channel
// filter digests make filter changes and later channel additions recoverable:
// an event is not lost just because no currently-enabled filter matched it.
func (d *DB) FanOutPendingEvents(ctx context.Context, limit int) (eventCount, deliveryCount int, err error) {
	if limit <= 0 {
		limit = 200
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()

	channels, err := listEnabledNotificationChannelsTx(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	if len(channels) == 0 {
		// Keep events pending until at least one channel exists. Marking them
		// fanned out here would permanently drop findings for a platform that
		// is configured to notify later.
		return 0, 0, tx.Commit()
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.id, e.kind, e.finding_id, e.snapshot
FROM notification_events e
WHERE EXISTS (
  SELECT 1 FROM notification_channels c
  WHERE c.enabled AND NOT EXISTS (
    SELECT 1 FROM notification_event_channels ec
    WHERE ec.event_id=e.id AND ec.channel_id=c.id
      AND ec.filter_digest=md5(c.filter::text)
  )
)
ORDER BY e.id FOR UPDATE OF e SKIP LOCKED LIMIT $1`, limit)
	if err != nil {
		return 0, 0, err
	}
	var (
		events      []NotificationEvent
		parsedSnaps []notify.Snapshot
	)
	for rows.Next() {
		var ev NotificationEvent
		if err := rows.Scan(&ev.ID, &ev.Kind, &ev.FindingID, &ev.Snapshot); err != nil {
			rows.Close()
			return 0, 0, err
		}
		var snap notify.Snapshot
		_ = json.Unmarshal(ev.Snapshot, &snap)
		snap.Kind = ev.Kind
		events = append(events, ev)
		parsedSnaps = append(parsedSnaps, snap)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if len(events) == 0 {
		return 0, 0, tx.Commit()
	}

	eventIDs := make([]int64, len(events))
	for i := range events {
		eventIDs[i] = events[i].ID
	}
	existing := map[[2]int64]string{}
	ecRows, err := tx.QueryContext(ctx, `SELECT event_id, channel_id, filter_digest
		FROM notification_event_channels WHERE event_id = ANY($1)`, eventIDs)
	if err != nil {
		return 0, 0, err
	}
	for ecRows.Next() {
		var eventID, channelID int64
		var digest string
		if err := ecRows.Scan(&eventID, &channelID, &digest); err != nil {
			ecRows.Close()
			return 0, 0, err
		}
		existing[[2]int64{eventID, channelID}] = digest
	}
	ecRows.Close()
	if err := ecRows.Err(); err != nil {
		return 0, 0, err
	}

	type pending struct {
		eventID   int64
		channelID int64
	}
	var toInsert []pending
	for i, snap := range parsedSnaps {
		for _, ch := range channels {
			digest := notificationFilterDigest(ch.Filter)
			key := [2]int64{events[i].ID, ch.ID}
			if existing[key] == digest {
				continue
			}
			matched := notify.Match(notify.ParseFilter(ch.Filter), snap)
			if _, err := tx.ExecContext(ctx, `INSERT INTO notification_event_channels
				(event_id, channel_id, filter_digest, matched) VALUES ($1,$2,$3,$4)
				ON CONFLICT (event_id, channel_id) DO UPDATE SET
				filter_digest=EXCLUDED.filter_digest, matched=EXCLUDED.matched, updated_at=now()`,
				events[i].ID, ch.ID, digest, matched); err != nil {
				return 0, 0, err
			}
			if matched {
				toInsert = append(toInsert, pending{eventID: events[i].ID, channelID: ch.ID})
			}
		}
	}
	if len(toInsert) > 0 {
		var (
			vals []string
			args []any
		)
		for _, p := range toInsert {
			vals = append(vals, fmt.Sprintf("($%d,$%d)", len(args)+1, len(args)+2))
			args = append(args, p.eventID, p.channelID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_deliveries(event_id,channel_id) VALUES `+
			strings.Join(vals, ",")+` ON CONFLICT (event_id,channel_id) DO NOTHING`, args...); err != nil {
			return 0, 0, err
		}
	}

	markArgs := make([]any, 0, len(events))
	placeholders := make([]string, 0, len(events))
	for _, ev := range events {
		markArgs = append(markArgs, ev.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(markArgs)))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_events SET fanned_out=true WHERE id IN (`+
		strings.Join(placeholders, ",")+`)`, markArgs...); err != nil {
		return 0, 0, err
	}
	return len(events), len(toInsert), tx.Commit()
}

func listEnabledNotificationChannelsTx(ctx context.Context, tx *sql.Tx) ([]*NotificationChannel, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, kind, config, mode, filter, rate_per_min
FROM notification_channels WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		var c NotificationChannel
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

func (d *DB) NotificationAssetNames(ctx context.Context, ids []int64) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph, args := placeholders(1, ids)
	rows, err := d.QueryContext(ctx, `SELECT id, type, domain, ip, url, app_name, bundle_id FROM assets WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	labels := map[int64]string{}
	for rows.Next() {
		var (
			id                int64
			typ               string
			domain, ip, url   sql.NullString
			appName, bundleID sql.NullString
		)
		if err := rows.Scan(&id, &typ, &domain, &ip, &url, &appName, &bundleID); err != nil {
			return nil, err
		}
		labels[id] = assetDisplayName(typ, domain.String, ip.String, url.String, appName.String, bundleID.String)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if label, ok := labels[id]; ok && label != "" {
			out = append(out, label)
		}
	}
	return out, nil
}

func assetDisplayName(typ, domain, ip, url, appName, bundleID string) string {
	pick := func(vals ...string) string {
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	switch typ {
	case "root_domain", "subdomain":
		return domain
	case "ip":
		return ip
	case "app":
		return pick(appName, bundleID)
	case "service", "endpoint":
		return pick(url, domain, ip)
	default:
		return pick(domain, ip, url, appName)
	}
}

// AntiFox finding-status hooks live in finding_enrichment.go, where status is
// actually stored; the raw findings table intentionally has no status column.

type NotificationStats struct {
	Channels     int   `json:"channels"`
	ChannelsOn   int   `json:"channels_on"`
	Pending      int   `json:"pending"`
	Failed       int   `json:"failed"`
	SentToday    int   `json:"sent_today"`
	BacklogAgeMS int64 `json:"backlog_age_ms"`
}

func (d *DB) NotificationStatsSnapshot(ctx context.Context) (*NotificationStats, error) {
	var s NotificationStats
	if err := d.QueryRowContext(ctx, `SELECT
    (SELECT count(*) FROM notification_channels),
    (SELECT count(*) FROM notification_channels WHERE enabled),
    (SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)),
    (SELECT count(*) FROM notification_deliveries WHERE state=$3),
    (SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at >= date_trunc('day', now())),
    COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=$1), 0)::bigint`,
		NotifyStatePending, NotifyStateSending, NotifyStateFailed, NotifyStateSent).
		Scan(&s.Channels, &s.ChannelsOn, &s.Pending, &s.Failed, &s.SentToday, &s.BacklogAgeMS); err != nil {
		return nil, err
	}
	return &s, nil
}

// PruneNotificationHistory bounds outbox growth without removing deliveries
// that still need to be sent. Events are retained while any delivery is
// pending or in flight; per-channel filter state is kept until its event goes.
func (d *DB) PruneNotificationHistory(maxAge time.Duration) error {
	if maxAge <= 0 {
		maxAge = 30 * 24 * time.Hour
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM notification_deliveries
		WHERE state IN ($1,$2,$3) AND created_at < now()-make_interval(secs => $4)`,
		NotifyStateSent, NotifyStateFailed, NotifyStateSkipped, int64(maxAge.Seconds())); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM notification_events e
		WHERE e.created_at < now()-make_interval(secs => $1)
		  AND NOT EXISTS (
		    SELECT 1 FROM notification_deliveries d
		    WHERE d.event_id=e.id AND d.state IN ($2,$3)
		  )`, int64(maxAge.Seconds()), NotifyStatePending, NotifyStateSending); err != nil {
		return err
	}
	return tx.Commit()
}

// PrunePolicyDecisions bounds explainability telemetry. Security events use a
// hash chain and are intentionally not pruned here.
func (d *DB) PrunePolicyDecisions(maxAge time.Duration) error {
	if maxAge <= 0 {
		maxAge = 90 * 24 * time.Hour
	}
	_, err := d.Exec(`DELETE FROM sec_policy_decisions WHERE created_at < now()-make_interval(secs => $1)`, int64(maxAge.Seconds()))
	return err
}
