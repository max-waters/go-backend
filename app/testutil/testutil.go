package testutil

import (
	"testing"

	"github.com/max-waters/go-backend/app/db"
)

// NoOpTx is an implementation of db.Tx that ignores all calls
// to Commit() or Rollback(). It is used for testing, to ensure
// that changes made to the database are not persisted after the
// test completes.
type NoOpTx struct {
	db.Tx
}

func (t *NoOpTx) Commit() error {
	return nil
}

func (t *NoOpTx) Rollback() error {
	return nil
}

// InitTestIsolation ensures that no changes made to the
// supplied SQLiteDb will be persisted after the test ends.
// It overrides the TxBegin function of the
// supplied SQLiteDb to instead return a NoOpTx, so any
// calls to Commit() ir Rollback() made by the
// SQLiteDb in the course of the test will be ignored.
// It also sets a Cleanup function on t that will rollback
// any changes.
func InitTestIsolation(t *testing.T, dbConn *db.SQLiteDb) {
	t.Helper()
	tx, err := dbConn.TxBegin()
	if err != nil {
		t.Fatalf("Cannot begin transaction: %s\n", err)
	}

	testTx := &NoOpTx{Tx: tx}

	originalTxBegin := dbConn.TxBegin

	dbConn.TxBegin = func() (db.Tx, error) {
		return testTx, nil
	}

	t.Cleanup(func() {
		dbConn.TxBegin = originalTxBegin
		if err := tx.Rollback(); err != nil {
			t.Fatalf("Cannot roll back transaction: %s\n", err)
		}
	})
}
