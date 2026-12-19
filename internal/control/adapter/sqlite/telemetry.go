package sqlite

import (
	"database/sql"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func (t *txn) UpsertTelemetry1m(r port.Telemetry1mRow) error {
	_, err := t.tx.Exec(
		`INSERT INTO node_telemetry_1m(node_id,bucket_ts,cpu_avg,mem_used,mem_total,disk_used,net_rx_bps,net_tx_bps)
		 VALUES(?,?,?,?,?,?,?,?)
		 ON CONFLICT(node_id,bucket_ts) DO UPDATE SET
		 cpu_avg=excluded.cpu_avg, mem_used=excluded.mem_used, mem_total=excluded.mem_total,
		 disk_used=excluded.disk_used, net_rx_bps=excluded.net_rx_bps, net_tx_bps=excluded.net_tx_bps`,
		r.NodeID, r.BucketTS, r.CPUAvg, int64(r.MemUsed), int64(r.MemTotal), int64(r.DiskUsed), r.NetRxBps, r.NetTxBps,
	)
	return err
}

func (t *txn) ListTelemetry1m(nodeID string, since int64) ([]port.Telemetry1mRow, error) {
	rows, err := t.tx.Query(
		`SELECT node_id,bucket_ts,cpu_avg,mem_used,mem_total,disk_used,net_rx_bps,net_tx_bps
		 FROM node_telemetry_1m WHERE node_id=? AND bucket_ts>=? ORDER BY bucket_ts ASC`,
		nodeID, since,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.Telemetry1mRow
	for rows.Next() {
		var r port.Telemetry1mRow
		var memUsed, memTotal, diskUsed int64
		if err := rows.Scan(&r.NodeID, &r.BucketTS, &r.CPUAvg, &memUsed, &memTotal, &diskUsed, &r.NetRxBps, &r.NetTxBps); err != nil {
			return nil, err
		}
		r.MemUsed = uint64(max(0, memUsed))
		r.MemTotal = uint64(max(0, memTotal))
		r.DiskUsed = uint64(max(0, diskUsed))
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) RecordTrafficSample(nodeID, month string, rxTotal, txTotal uint64, now int64) error {
	var curRx, curTx, lastRx, lastTx int64
	err := t.tx.QueryRow(
		`SELECT rx_bytes,tx_bytes,last_rx,last_tx FROM node_traffic_monthly WHERE node_id=? AND month=?`,
		nodeID, month,
	).Scan(&curRx, &curTx, &lastRx, &lastTx)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = t.tx.Exec(
			`INSERT INTO node_traffic_monthly(node_id,month,rx_bytes,tx_bytes,last_rx,last_tx,updated_at)
			 VALUES(?,?,0,0,?,?,?)`,
			nodeID, month, int64(rxTotal), int64(txTotal), now,
		)
		return err
	}
	if err != nil {
		return err
	}
	var drx, dtx uint64
	if rxTotal >= uint64(lastRx) {
		drx = rxTotal - uint64(lastRx)
	} else {
		// Counter reset (e.g. host reboot).
		drx = rxTotal
	}
	if txTotal >= uint64(lastTx) {
		dtx = txTotal - uint64(lastTx)
	} else {
		dtx = txTotal
	}
	_, err = t.tx.Exec(
		`UPDATE node_traffic_monthly SET rx_bytes=?, tx_bytes=?, last_rx=?, last_tx=?, updated_at=? WHERE node_id=? AND month=?`,
		curRx+int64(drx), curTx+int64(dtx), int64(rxTotal), int64(txTotal), now, nodeID, month,
	)
	return err
}

func (t *txn) ListTrafficMonthly(month string) ([]port.TrafficMonthlyRow, error) {
	rows, err := t.tx.Query(
		`SELECT node_id,month,rx_bytes,tx_bytes,last_rx,last_tx,updated_at FROM node_traffic_monthly WHERE month=? ORDER BY node_id ASC`,
		month,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.TrafficMonthlyRow
	for rows.Next() {
		var r port.TrafficMonthlyRow
		var rx, tx, lrx, ltx int64
		if err := rows.Scan(&r.NodeID, &r.Month, &rx, &tx, &lrx, &ltx, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.RxBytes = uint64(max(0, rx))
		r.TxBytes = uint64(max(0, tx))
		r.LastRx = uint64(max(0, lrx))
		r.LastTx = uint64(max(0, ltx))
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) RekeyTelemetryNode(fromID, toID string) error {
	if fromID == "" || toID == "" || fromID == toID {
		return nil
	}
	if _, err := t.tx.Exec(
		`INSERT OR REPLACE INTO node_telemetry_1m(node_id,bucket_ts,cpu_avg,mem_used,mem_total,disk_used,net_rx_bps,net_tx_bps)
		 SELECT ?,bucket_ts,cpu_avg,mem_used,mem_total,disk_used,net_rx_bps,net_tx_bps
		 FROM node_telemetry_1m WHERE node_id=?`,
		toID, fromID,
	); err != nil {
		return err
	}
	if _, err := t.tx.Exec(`DELETE FROM node_telemetry_1m WHERE node_id=?`, fromID); err != nil {
		return err
	}

	type trafficRow struct {
		month            string
		rx, tx, lrx, ltx int64
		updatedAt        int64
	}
	rows, err := t.tx.Query(
		`SELECT month,rx_bytes,tx_bytes,last_rx,last_tx,updated_at FROM node_traffic_monthly WHERE node_id=?`,
		fromID,
	)
	if err != nil {
		return err
	}
	var src []trafficRow
	for rows.Next() {
		var r trafficRow
		if err := rows.Scan(&r.month, &r.rx, &r.tx, &r.lrx, &r.ltx, &r.updatedAt); err != nil {
			rows.Close()
			return err
		}
		src = append(src, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, r := range src {
		var dstRx, dstTx, dstLrx, dstLtx, dstUpd int64
		err := t.tx.QueryRow(
			`SELECT rx_bytes,tx_bytes,last_rx,last_tx,updated_at FROM node_traffic_monthly WHERE node_id=? AND month=?`,
			toID, r.month,
		).Scan(&dstRx, &dstTx, &dstLrx, &dstLtx, &dstUpd)
		if errors.Is(err, sql.ErrNoRows) {
			if _, err := t.tx.Exec(
				`UPDATE node_traffic_monthly SET node_id=? WHERE node_id=? AND month=?`,
				toID, fromID, r.month,
			); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		mergedLrx, mergedLtx, mergedUpd := dstLrx, dstLtx, dstUpd
		if r.updatedAt >= dstUpd {
			mergedLrx, mergedLtx, mergedUpd = r.lrx, r.ltx, r.updatedAt
		}
		if _, err := t.tx.Exec(
			`UPDATE node_traffic_monthly SET rx_bytes=?, tx_bytes=?, last_rx=?, last_tx=?, updated_at=? WHERE node_id=? AND month=?`,
			dstRx+r.rx, dstTx+r.tx, mergedLrx, mergedLtx, mergedUpd, toID, r.month,
		); err != nil {
			return err
		}
		if _, err := t.tx.Exec(
			`DELETE FROM node_traffic_monthly WHERE node_id=? AND month=?`,
			fromID, r.month,
		); err != nil {
			return err
		}
	}
	return nil
}
