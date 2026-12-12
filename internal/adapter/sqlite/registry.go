package sqlite

import (
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
)

// registryDDL is the services table of the daemon's registrations (it
// replaces the contract table in the schema when the daemon's service
// module goes).
const registryDDL = `CREATE TABLE services(
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  backend TEXT NOT NULL CHECK(backend IN ('systemd','nohup')),
  unit TEXT NOT NULL DEFAULT '',
  installed INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL,
  run_user TEXT NOT NULL DEFAULT '', run_group TEXT NOT NULL DEFAULT '',
  program TEXT NOT NULL DEFAULT '',
  monitor TEXT NOT NULL,
  dirs TEXT NOT NULL,
  updated_at INTEGER NOT NULL);`

const regCols = `name,kind,origin,backend,unit,installed,revision,run_user,run_group,program,monitor,dirs,updated_at`

func scanRegistration(sc interface{ Scan(...any) error }) (machine.Service, error) {
	var s machine.Service
	var mon, dirs string
	if err := sc.Scan(&s.Name, &s.Kind, &s.Origin, &s.Backend, &s.Unit, &s.Installed, &s.Revision, &s.RunUser, &s.RunGroup, &s.Program, &mon, &dirs, &s.UpdatedAt); err != nil {
		return s, notFound(err)
	}
	if err := json.Unmarshal([]byte(mon), &s.Monitor); err != nil {
		return s, fmt.Errorf("corrupt monitor of service %s: %w", s.Name, err)
	}
	if err := json.Unmarshal([]byte(dirs), &s.Dirs); err != nil {
		return s, fmt.Errorf("corrupt dirs of service %s: %w", s.Name, err)
	}
	return s, nil
}

func (t *txn) Registration(name string) (machine.Service, error) {
	return scanRegistration(t.tx.QueryRow(`SELECT `+regCols+` FROM services WHERE name=?`, name))
}

func (t *txn) Registrations() ([]machine.Service, error) {
	rows, err := t.tx.Query(`SELECT ` + regCols + ` FROM services ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var out []machine.Service
	for rows.Next() {
		s, err := scanRegistration(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, s)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

// PutRegistration replaces the registration.
func (t *txn) PutRegistration(s machine.Service) error {
	mon, err := json.Marshal(s.Monitor)
	if err != nil {
		return err
	}
	dirs, err := json.Marshal(s.Dirs)
	if err != nil {
		return err
	}
	if _, err := t.exec(`INSERT INTO services(`+regCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(name) DO UPDATE SET kind=excluded.kind,origin=excluded.origin,backend=excluded.backend,unit=excluded.unit,installed=excluded.installed,
revision=excluded.revision,run_user=excluded.run_user,run_group=excluded.run_group,program=excluded.program,
monitor=excluded.monitor,dirs=excluded.dirs,updated_at=excluded.updated_at`,
		s.Name, s.Kind, s.Origin, s.Backend, s.Unit, s.Installed, s.Revision, s.RunUser, s.RunGroup, s.Program, string(mon), string(dirs), s.UpdatedAt); err != nil {
		return err
	}
	return nil
}

// DeleteRegistration deletes the registration (its bindings go with it).
func (t *txn) DeleteRegistration(name string) error {
	_, err := t.exec(`DELETE FROM services WHERE name=?`, name)
	return err
}
