package sqlite

func (t *txn) PutRestoreChunk(jobID string, index, total int, data []byte) error {
	_, err := t.tx.Exec(`INSERT INTO node_restore_chunks(job_id,idx,total,data) VALUES(?,?,?,?)
ON CONFLICT(job_id,idx) DO UPDATE SET total=excluded.total, data=excluded.data`, jobID, index, total, data)
	return err
}

func (t *txn) RestoreChunks(jobID string) (int, [][]byte, error) {
	var total int
	err := t.tx.QueryRow(`SELECT COALESCE(MAX(total),0) FROM node_restore_chunks WHERE job_id=?`, jobID).Scan(&total)
	if err != nil || total == 0 {
		return 0, nil, err
	}
	rows, err := t.tx.Query(`SELECT idx, data FROM node_restore_chunks WHERE job_id=?`, jobID)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	parts := make([][]byte, total)
	got := 0
	for rows.Next() {
		var idx int
		var data []byte
		if err := rows.Scan(&idx, &data); err != nil {
			return 0, nil, err
		}
		if idx < 0 || idx >= total {
			continue
		}
		parts[idx] = data
		got++
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	if got != total {
		return total, nil, nil
	}
	return total, parts, nil
}

func (t *txn) DeleteRestoreChunks(jobID string) error {
	_, err := t.tx.Exec(`DELETE FROM node_restore_chunks WHERE job_id=?`, jobID)
	return err
}
