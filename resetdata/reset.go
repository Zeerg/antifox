// Package resetdata performs a pending engagement-data reset at boot.
//
// A reset is requested at runtime (db.RequestDataReset) and the server then
// restarts. Doing the wipe in the running process would leave engine loops,
// per-task maps and resumable transcripts pointing at deleted rows; at boot none
// of that exists yet.
package resetdata

import (
	"fmt"
	"log"
	"os"

	"antifox/db"
	"antifox/engine/tool"
)

// ApplyPending runs a pending reset, if any. It must be called after the DB is
// open and before anything reads task state or opens files in dataDir (the
// traffic store in particular). Both paths must be absolute. Failure is logged
// and recorded, not returned: the server still starts, and the settings page
// shows the error.
func ApplyPending(pg *db.DB, dataDir, skillDir string, preserveFiles ...string) {
	req, err := pg.PendingDataReset()
	if err != nil {
		log.Printf("[reset] cannot read the pending reset request: %v", err)
		return
	}
	if req == nil {
		return
	}
	log.Printf("[reset] wiping engagement data (requested by %s at %s)", req.By, req.At.Format("2006-01-02 15:04:05Z07:00"))
	if err := wipe(pg, dataDir, skillDir, preserveFiles...); err != nil {
		log.Printf("[reset] failed: %v", err)
		if ferr := pg.FailDataReset(err); ferr != nil {
			log.Printf("[reset] cannot record the failure: %v", ferr)
		}
		pg.RecordAudit(req.By, "system", "reset_data", "fail", "", err.Error(), nil)
		return
	}
	log.Printf("[reset] engagement data wiped")
	pg.RecordAudit(req.By, "system", "reset_data", "success", "", "engagement data wiped", nil)
}

// wipe removes files before touching the DB. The DB wipe restarts id
// sequences, and transcripts named after task and conversation ids are resumed
// by new sessions, so the DB must only be wiped once those files are gone.
func wipe(pg *db.DB, dataDir, skillDir string, preserveFiles ...string) error {
	if err := WipeDataDir(dataDir, skillDir, preserveFiles...); err != nil {
		return fmt.Errorf("data dir not fully wiped, database left untouched: %w", err)
	}
	// Background-command output, kept per session id outside the data dir. No
	// session exists yet at boot, so nothing live is in there.
	if err := os.RemoveAll(tool.BaseTaskDir()); err != nil {
		return fmt.Errorf("background task output not removed, database left untouched: %w", err)
	}
	return pg.WipeEngagementData()
}
