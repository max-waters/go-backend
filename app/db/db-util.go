package db

import (
	"database/sql"
	"fmt"
	"log/slog"

	"github.com/max-waters/go-backend/app/util"
)

func TxWrapExec(txFunc TxBeginFunc, f func(*DbContext) error) error {
	tx, err := txFunc()
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	dbCtx := &DbContext{
		Tx: tx,
	}

	if err := f(dbCtx); err != nil {
		if rollBackErr := tx.Rollback(); rollBackErr != nil {
			return fmt.Errorf("rolling back transaction: %w. source error: %w", err, rollBackErr)
		}
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}

	return nil
}

func TxWrapQuery[A any](txFunc TxBeginFunc, f func(*DbContext) (A, error)) (A, error) {
	tx, err := txFunc()
	if err != nil {
		return util.Zero[A](), fmt.Errorf("beginning transaction: %w", err)
	}
	dbCtx := &DbContext{
		Tx: tx,
	}

	result, err := f(dbCtx)
	if err != nil {
		if rollBackErr := tx.Rollback(); rollBackErr != nil {
			return util.Zero[A](), fmt.Errorf("rolling back transaction: %w. source error: %w", err, rollBackErr)
		}
		return util.Zero[A](), err
	}

	if err := tx.Commit(); err != nil {
		return util.Zero[A](), fmt.Errorf("committing transaction: %w", err)
	}

	return result, nil
}

type Row interface {
	Scan(dest ...any) error
}

type Scanable interface {
	Scan(row Row) error
}

type scanablePtr[A any] interface {
	*A
	Scanable
}

func ScanRows[A any, S scanablePtr[A]](rows *sql.Rows) ([]S, error) {
	defer rows.Close()
	scanned := []S{}
	for rows.Next() {
		s := S(new(A))
		if err := s.Scan(rows); err != nil {
			slog.Error(fmt.Sprintf("error scanning row of type %T", s), "err", err)
			return nil, fmt.Errorf("error scanning row of type %T: %w", s, err)
		}
		scanned = append(scanned, s)
	}
	return scanned, nil
}

func ScanRow[A any, S scanablePtr[A]](row Row) (S, error) {
	s := S(new(A))
	err := s.Scan(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		slog.Error(fmt.Sprintf("error scanning row of type %T", s), "err", err)
		return nil, fmt.Errorf("error scanning row of type %T: %w", s, err)
	}
	return s, nil
}

func CheckRowsAffected(result sql.Result, expected int) error {
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != int64(expected) {
		return fmt.Errorf("expected %d rows affected, found %d", expected, n)
	}
	return nil
}
