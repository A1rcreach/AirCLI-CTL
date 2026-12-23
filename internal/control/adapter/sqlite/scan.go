package sqlite

import (
	"database/sql"
	"errors"
	"iter"
)

// rowScanner is satisfied by both *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

// scanFunc decodes a single SQL row into T.
type scanFunc[T any] func(rowScanner) (T, error)

// querySeq executes q on tx and yields decoded rows as an iter.Seq2.
// rows.Close is always called—even when the caller breaks out of range early—
// and any Query or rows.Err failure is yielded as a terminal (zero, err).
func querySeq[T any](tx *sql.Tx, scan scanFunc[T], q string, args ...any) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var zero T
		rows, err := tx.Query(q, args...)
		if err != nil {
			yield(zero, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			v, err := scan(rows)
			if err != nil {
				yield(zero, err)
				return
			}
			if !yield(v, nil) {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(zero, err)
		}
	}
}

// queryAll executes q on tx and materializes all rows into a slice.
func queryAll[T any](tx *sql.Tx, scan scanFunc[T], q string, args ...any) ([]T, error) {
	var out []T
	for v, err := range querySeq(tx, scan, q, args...) {
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// queryOne executes q on tx and decodes at most one row.
// sql.ErrNoRows is normalized to (zero, false, nil).
func queryOne[T any](tx *sql.Tx, scan scanFunc[T], q string, args ...any) (T, bool, error) {
	v, err := scan(tx.QueryRow(q, args...))
	if errors.Is(err, sql.ErrNoRows) {
		var zero T
		return zero, false, nil
	}
	if err != nil {
		var zero T
		return zero, false, err
	}
	return v, true, nil
}

// scanScalar decodes a single-column row into T.
func scanScalar[T any](r rowScanner) (T, error) {
	var v T
	err := r.Scan(&v)
	return v, err
}

// nullVal converts *T into sql.Null[T].
func nullVal[T any](p *T) sql.Null[T] {
	if p == nil {
		return sql.Null[T]{}
	}
	return sql.Null[T]{V: *p, Valid: true}
}

// ptrOf converts sql.Null[T] into *T (nil when !n.Valid).
func ptrOf[T any](n sql.Null[T]) *T {
	if !n.Valid {
		return nil
	}
	v := n.V
	return &v
}
