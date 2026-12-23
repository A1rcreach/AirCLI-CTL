package sqlite

// IgnoredObjects lists the object keys discovery is kept off.
func (t *txn) IgnoredObjects() ([]string, error) {
	out, err := queryAll(t.tx, scanScalar[string], `SELECT key FROM discovery_ignored ORDER BY key`)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []string{}, nil
	}
	return out, nil
}

// IgnoreObject keeps discovery off key (again: no change).
func (t *txn) IgnoreObject(key, by string, at int64) error {
	_, err := t.exec(`INSERT INTO discovery_ignored(key,by,at) VALUES(?,?,?) ON CONFLICT(key) DO NOTHING`, key, by, at)
	return err
}

// UnignoreObject lets discovery back on key.
func (t *txn) UnignoreObject(key string) error {
	_, err := t.exec(`DELETE FROM discovery_ignored WHERE key=?`, key)
	return err
}

// DiscoveryBookkeeping reads when each object was first seen and since
// when each service's object is missing (unix seconds).
func (t *txn) DiscoveryBookkeeping() (map[string]int64, map[string]int64, error) {
	seen, err := t.pairs(`SELECT key,first_seen FROM discovery_seen`)
	if err != nil {
		return nil, nil, err
	}
	missing, err := t.pairs(`SELECT service,since FROM discovery_missing`)
	return seen, missing, err
}

// PutDiscoveryBookkeeping replaces the bookkeeping.
func (t *txn) PutDiscoveryBookkeeping(seen, missing map[string]int64) error {
	if _, err := t.exec(`DELETE FROM discovery_seen`); err != nil {
		return err
	}
	if _, err := t.exec(`DELETE FROM discovery_missing`); err != nil {
		return err
	}
	for k, v := range seen {
		if _, err := t.exec(`INSERT INTO discovery_seen(key,first_seen) VALUES(?,?)`, k, v); err != nil {
			return err
		}
	}
	for k, v := range missing {
		if _, err := t.exec(`INSERT INTO discovery_missing(service,since) VALUES(?,?)`, k, v); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) pairs(q string) (map[string]int64, error) {
	type kv struct {
		k string
		v int64
	}
	out := map[string]int64{}
	for p, err := range querySeq(t.tx, func(r rowScanner) (kv, error) {
		var p kv
		err := r.Scan(&p.k, &p.v)
		return p, err
	}, q) {
		if err != nil {
			return nil, err
		}
		out[p.k] = p.v
	}
	return out, nil
}
