package sqlite

import (
	"database/sql"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func nullF64(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

func nullU64(p *uint64) any {
	if p == nil {
		return nil
	}
	return int64(*p)
}

func ptrF64(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	v := n.Float64
	return &v
}

func ptrU64(n sql.NullInt64) *uint64 {
	if !n.Valid || n.Int64 < 0 {
		return nil
	}
	v := uint64(n.Int64)
	return &v
}

func ptrU64FromF64(n sql.NullFloat64) *uint64 {
	if !n.Valid || n.Float64 < 0 {
		return nil
	}
	v := uint64(n.Float64 + 0.5)
	return &v
}

const rollupCols = `node_id,bucket_ts,sample_count,cpu_avg,cpu_max,cpu_iowait_avg,cpu_steal_avg,load1_avg,load1_max,mem_used_avg,mem_used_max,mem_total,swap_used_max,swap_total,disk_used_max,disk_total,disk_io_util_avg,disk_read_bps_avg,disk_write_bps_avg,net_rx_bps_avg,net_rx_bps_max,net_tx_bps_avg,net_tx_bps_max,tcp_estab_max,psi_cpu_avg,psi_io_avg`

func (t *txn) upsertRollup(table string, r port.TelemetryRollupRow) error {
	q := fmt.Sprintf(`INSERT INTO %s(`+rollupCols+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id,bucket_ts) DO UPDATE SET
			sample_count=excluded.sample_count,
			cpu_avg=excluded.cpu_avg, cpu_max=excluded.cpu_max,
			cpu_iowait_avg=excluded.cpu_iowait_avg, cpu_steal_avg=excluded.cpu_steal_avg,
			load1_avg=excluded.load1_avg, load1_max=excluded.load1_max,
			mem_used_avg=excluded.mem_used_avg, mem_used_max=excluded.mem_used_max, mem_total=excluded.mem_total,
			swap_used_max=excluded.swap_used_max, swap_total=excluded.swap_total,
			disk_used_max=excluded.disk_used_max, disk_total=excluded.disk_total,
			disk_io_util_avg=excluded.disk_io_util_avg, disk_read_bps_avg=excluded.disk_read_bps_avg, disk_write_bps_avg=excluded.disk_write_bps_avg,
			net_rx_bps_avg=excluded.net_rx_bps_avg, net_rx_bps_max=excluded.net_rx_bps_max,
			net_tx_bps_avg=excluded.net_tx_bps_avg, net_tx_bps_max=excluded.net_tx_bps_max,
			tcp_estab_max=excluded.tcp_estab_max,
			psi_cpu_avg=excluded.psi_cpu_avg, psi_io_avg=excluded.psi_io_avg`, table)
	_, err := t.tx.Exec(q,
		r.NodeID, r.BucketTS, r.SampleCount,
		nullF64(r.CPUAvg), nullF64(r.CPUMax), nullF64(r.CPUIOWaitAvg), nullF64(r.CPUStealAvg),
		nullF64(r.Load1Avg), nullF64(r.Load1Max),
		nullU64(r.MemUsedAvg), nullU64(r.MemUsedMax), nullU64(r.MemTotal),
		nullU64(r.SwapUsedMax), nullU64(r.SwapTotal),
		nullU64(r.DiskUsedMax), nullU64(r.DiskTotal),
		nullF64(r.DiskIOUtilAvg), nullF64(r.DiskReadBpsAvg), nullF64(r.DiskWriteBpsAvg),
		nullF64(r.NetRxBpsAvg), nullF64(r.NetRxBpsMax), nullF64(r.NetTxBpsAvg), nullF64(r.NetTxBpsMax),
		nullU64(r.TCPEstabMax),
		nullF64(r.PSICPUAvg), nullF64(r.PSIIOAvg),
	)
	return err
}

func (t *txn) listRollup(table, nodeID string, since, until int64) ([]port.TelemetryRollupRow, error) {
	var rows *sql.Rows
	var err error
	if until > 0 {
		q := fmt.Sprintf(`SELECT `+rollupCols+` FROM %s WHERE node_id=? AND bucket_ts>=? AND bucket_ts<=? ORDER BY bucket_ts ASC`, table)
		rows, err = t.tx.Query(q, nodeID, since, until)
	} else {
		q := fmt.Sprintf(`SELECT `+rollupCols+` FROM %s WHERE node_id=? AND bucket_ts>=? ORDER BY bucket_ts ASC`, table)
		rows, err = t.tx.Query(q, nodeID, since)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.TelemetryRollupRow
	for rows.Next() {
		var r port.TelemetryRollupRow
		var cpuAvg, cpuMax, iowait, steal, loadAvg, loadMax sql.NullFloat64
		var memAvg, memMax, memTot, swapMax, swapTot, diskMax, diskTot, tcpMax sql.NullInt64
		var ioUtil, diskR, diskW, rxAvg, rxMax, txAvg, txMax, psiCPU, psiIO sql.NullFloat64
		if err := rows.Scan(
			&r.NodeID, &r.BucketTS, &r.SampleCount,
			&cpuAvg, &cpuMax, &iowait, &steal, &loadAvg, &loadMax,
			&memAvg, &memMax, &memTot, &swapMax, &swapTot, &diskMax, &diskTot,
			&ioUtil, &diskR, &diskW, &rxAvg, &rxMax, &txAvg, &txMax,
			&tcpMax, &psiCPU, &psiIO,
		); err != nil {
			return nil, err
		}
		r.CPUAvg, r.CPUMax = ptrF64(cpuAvg), ptrF64(cpuMax)
		r.CPUIOWaitAvg, r.CPUStealAvg = ptrF64(iowait), ptrF64(steal)
		r.Load1Avg, r.Load1Max = ptrF64(loadAvg), ptrF64(loadMax)
		r.MemUsedAvg, r.MemUsedMax, r.MemTotal = ptrU64(memAvg), ptrU64(memMax), ptrU64(memTot)
		r.SwapUsedMax, r.SwapTotal = ptrU64(swapMax), ptrU64(swapTot)
		r.DiskUsedMax, r.DiskTotal = ptrU64(diskMax), ptrU64(diskTot)
		r.DiskIOUtilAvg, r.DiskReadBpsAvg, r.DiskWriteBpsAvg = ptrF64(ioUtil), ptrF64(diskR), ptrF64(diskW)
		r.NetRxBpsAvg, r.NetRxBpsMax = ptrF64(rxAvg), ptrF64(rxMax)
		r.NetTxBpsAvg, r.NetTxBpsMax = ptrF64(txAvg), ptrF64(txMax)
		r.TCPEstabMax = ptrU64(tcpMax)
		r.PSICPUAvg, r.PSIIOAvg = ptrF64(psiCPU), ptrF64(psiIO)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) UpsertRollup1m(r port.TelemetryRollupRow) error {
	return t.upsertRollup("telemetry_rollup_1m", r)
}

func (t *txn) ListRollup1m(nodeID string, since, until int64) ([]port.TelemetryRollupRow, error) {
	return t.listRollup("telemetry_rollup_1m", nodeID, since, until)
}

func (t *txn) UpsertRollup10m(r port.TelemetryRollupRow) error {
	return t.upsertRollup("telemetry_rollup_10m", r)
}

func (t *txn) ListRollup10m(nodeID string, since, until int64) ([]port.TelemetryRollupRow, error) {
	return t.listRollup("telemetry_rollup_10m", nodeID, since, until)
}

// Aggregate1mTo10m computes an exact weighted rollup over [bucket10m, bucket10m+600).
func (t *txn) Aggregate1mTo10m(nodeID string, bucket10m int64) (port.TelemetryRollupRow, bool, error) {
	wAvg := func(col string) string {
		return fmt.Sprintf("CASE WHEN SUM(CASE WHEN %s IS NOT NULL THEN sample_count ELSE 0 END) > 0 THEN SUM(CASE WHEN %s IS NOT NULL THEN %s * sample_count ELSE 0 END) * 1.0 / SUM(CASE WHEN %s IS NOT NULL THEN sample_count ELSE 0 END) ELSE NULL END", col, col, col, col)
	}
	q := fmt.Sprintf(`SELECT
		COALESCE(SUM(sample_count), 0),
		%s, MAX(cpu_max), %s, %s,
		%s, MAX(load1_max),
		%s, MAX(mem_used_max), MAX(mem_total),
		MAX(swap_used_max), MAX(swap_total),
		MAX(disk_used_max), MAX(disk_total),
		%s, %s, %s,
		%s, MAX(net_rx_bps_max), %s, MAX(net_tx_bps_max),
		MAX(tcp_estab_max),
		%s, %s
		FROM telemetry_rollup_1m
		WHERE node_id=? AND bucket_ts>=? AND bucket_ts<?`,
		wAvg("cpu_avg"), wAvg("cpu_iowait_avg"), wAvg("cpu_steal_avg"),
		wAvg("load1_avg"),
		wAvg("mem_used_avg"),
		wAvg("disk_io_util_avg"), wAvg("disk_read_bps_avg"), wAvg("disk_write_bps_avg"),
		wAvg("net_rx_bps_avg"), wAvg("net_tx_bps_avg"),
		wAvg("psi_cpu_avg"), wAvg("psi_io_avg"),
	)
	var count int
	var cpuAvg, cpuMax, iowait, steal, loadAvg, loadMax, memAvg sql.NullFloat64
	var memMax, memTot, swapMax, swapTot, diskMax, diskTot, tcpMax sql.NullInt64
	var ioUtil, diskR, diskW, rxAvg, rxMax, txAvg, txMax, psiCPU, psiIO sql.NullFloat64
	err := t.tx.QueryRow(q, nodeID, bucket10m, bucket10m+600).Scan(
		&count,
		&cpuAvg, &cpuMax, &iowait, &steal, &loadAvg, &loadMax,
		&memAvg, &memMax, &memTot, &swapMax, &swapTot, &diskMax, &diskTot,
		&ioUtil, &diskR, &diskW, &rxAvg, &rxMax, &txAvg, &txMax,
		&tcpMax, &psiCPU, &psiIO,
	)
	if err != nil {
		return port.TelemetryRollupRow{}, false, err
	}
	if count == 0 {
		return port.TelemetryRollupRow{}, false, nil
	}
	return port.TelemetryRollupRow{
		NodeID:          nodeID,
		BucketTS:        bucket10m,
		SampleCount:     count,
		CPUAvg:          ptrF64(cpuAvg),
		CPUMax:          ptrF64(cpuMax),
		CPUIOWaitAvg:    ptrF64(iowait),
		CPUStealAvg:     ptrF64(steal),
		Load1Avg:        ptrF64(loadAvg),
		Load1Max:        ptrF64(loadMax),
		MemUsedAvg:      ptrU64FromF64(memAvg),
		MemUsedMax:      ptrU64(memMax),
		MemTotal:        ptrU64(memTot),
		SwapUsedMax:     ptrU64(swapMax),
		SwapTotal:       ptrU64(swapTot),
		DiskUsedMax:     ptrU64(diskMax),
		DiskTotal:       ptrU64(diskTot),
		DiskIOUtilAvg:   ptrF64(ioUtil),
		DiskReadBpsAvg:  ptrF64(diskR),
		DiskWriteBpsAvg: ptrF64(diskW),
		NetRxBpsAvg:     ptrF64(rxAvg),
		NetRxBpsMax:     ptrF64(rxMax),
		NetTxBpsAvg:     ptrF64(txAvg),
		NetTxBpsMax:     ptrF64(txMax),
		TCPEstabMax:     ptrU64(tcpMax),
		PSICPUAvg:       ptrF64(psiCPU),
		PSIIOAvg:        ptrF64(psiIO),
	}, true, nil
}

func (t *txn) pruneRollup(table string, beforeTS int64, limit int) (int64, error) {
	if limit <= 0 {
		limit = 5000
	}
	q := fmt.Sprintf(`DELETE FROM %s WHERE rowid IN (SELECT rowid FROM %s WHERE bucket_ts < ? LIMIT ?)`, table, table)
	res, err := t.tx.Exec(q, beforeTS, limit)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (t *txn) PruneRollup1m(beforeTS int64, limit int) (int64, error) {
	return t.pruneRollup("telemetry_rollup_1m", beforeTS, limit)
}

func (t *txn) PruneRollup10m(beforeTS int64, limit int) (int64, error) {
	return t.pruneRollup("telemetry_rollup_10m", beforeTS, limit)
}

func (t *txn) RecordTrafficSample(nodeID, month string, rxTotal, txTotal uint64, now int64) error {
	var rxBytes, txBytes, lastRx, lastTx uint64
	err := t.tx.QueryRow(
		`SELECT rx_bytes,tx_bytes,last_rx,last_tx FROM telemetry_traffic_monthly WHERE node_id=? AND month=?`,
		nodeID, month,
	).Scan(&rxBytes, &txBytes, &lastRx, &lastTx)
	if err == sql.ErrNoRows {
		_, err = t.tx.Exec(
			`INSERT INTO telemetry_traffic_monthly(node_id,month,rx_bytes,tx_bytes,last_rx,last_tx,updated_at) VALUES(?,?,0,0,?,?,?)`,
			nodeID, month, rxTotal, txTotal, now,
		)
		return err
	}
	if err != nil {
		return err
	}
	// Handle both normal monotonic growth and host reboot counter reset (curr < last).
	var dRx, dTx uint64
	if rxTotal >= lastRx {
		dRx = rxTotal - lastRx
	} else {
		dRx = rxTotal
	}
	if txTotal >= lastTx {
		dTx = txTotal - lastTx
	} else {
		dTx = txTotal
	}
	_, err = t.tx.Exec(
		`UPDATE telemetry_traffic_monthly SET rx_bytes=?, tx_bytes=?, last_rx=?, last_tx=?, updated_at=? WHERE node_id=? AND month=?`,
		rxBytes+dRx, txBytes+dTx, rxTotal, txTotal, now, nodeID, month,
	)
	return err
}

func (t *txn) ListTrafficMonthly(month string) ([]port.TrafficMonthlyRow, error) {
	rows, err := t.tx.Query(
		`SELECT node_id,month,rx_bytes,tx_bytes,last_rx,last_tx,updated_at FROM telemetry_traffic_monthly WHERE month=? ORDER BY node_id ASC`,
		month,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.TrafficMonthlyRow
	for rows.Next() {
		var r port.TrafficMonthlyRow
		if err := rows.Scan(&r.NodeID, &r.Month, &r.RxBytes, &r.TxBytes, &r.LastRx, &r.LastTx, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) rekeyRollupTable(table, fromID, toID string) error {
	// Replace node_id for all buckets from fromID into toID, then remove fromID rows.
	colsNoNode := rollupCols[len("node_id,"):]
	q := fmt.Sprintf(`INSERT OR REPLACE INTO %s(node_id,%s) SELECT ?,%s FROM %s WHERE node_id=?`, table, colsNoNode, colsNoNode, table)
	if _, err := t.tx.Exec(q, toID, fromID); err != nil {
		return err
	}
	_, err := t.tx.Exec(fmt.Sprintf(`DELETE FROM %s WHERE node_id=?`, table), fromID)
	return err
}

func (t *txn) RekeyTelemetryNode(fromID, toID string) error {
	if fromID == "" || toID == "" || fromID == toID {
		return nil
	}
	if err := t.rekeyRollupTable("telemetry_rollup_1m", fromID, toID); err != nil {
		return err
	}
	if err := t.rekeyRollupTable("telemetry_rollup_10m", fromID, toID); err != nil {
		return err
	}
	rows, err := t.tx.Query(
		`SELECT month,rx_bytes,tx_bytes,last_rx,last_tx,updated_at FROM telemetry_traffic_monthly WHERE node_id=?`,
		fromID,
	)
	if err != nil {
		return err
	}
	type trafficRow struct {
		month            string
		rx, tx, lRx, lTx uint64
		updated          int64
	}
	var src []trafficRow
	for rows.Next() {
		var r trafficRow
		if err := rows.Scan(&r.month, &r.rx, &r.tx, &r.lRx, &r.lTx, &r.updated); err != nil {
			_ = rows.Close()
			return err
		}
		src = append(src, r)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, r := range src {
		var dRx, dTx, dLRx, dLTx uint64
		var dUpdated int64
		err := t.tx.QueryRow(
			`SELECT rx_bytes,tx_bytes,last_rx,last_tx,updated_at FROM telemetry_traffic_monthly WHERE node_id=? AND month=?`,
			toID, r.month,
		).Scan(&dRx, &dTx, &dLRx, &dLTx, &dUpdated)
		if err == sql.ErrNoRows {
			if _, err := t.tx.Exec(
				`UPDATE telemetry_traffic_monthly SET node_id=? WHERE node_id=? AND month=?`,
				toID, fromID, r.month,
			); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		lastRx, lastTx, updated := dLRx, dLTx, dUpdated
		if r.updated >= dUpdated {
			lastRx, lastTx, updated = r.lRx, r.lTx, r.updated
		}
		if _, err := t.tx.Exec(
			`UPDATE telemetry_traffic_monthly SET rx_bytes=?, tx_bytes=?, last_rx=?, last_tx=?, updated_at=? WHERE node_id=? AND month=?`,
			dRx+r.rx, dTx+r.tx, lastRx, lastTx, updated, toID, r.month,
		); err != nil {
			return err
		}
		if _, err := t.tx.Exec(`DELETE FROM telemetry_traffic_monthly WHERE node_id=? AND month=?`, fromID, r.month); err != nil {
			return err
		}
	}
	return nil
}
