package sqlite

import (
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// registryDDL is the services table of the host agent's registrations (it
// replaces the contract table in the schema when the host agent's service
// module goes).
const registryDDL = `CREATE TABLE services(
  name TEXT PRIMARY KEY,
  home TEXT NOT NULL DEFAULT '',
  grp TEXT NOT NULL DEFAULT '',
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  runtime TEXT NOT NULL CHECK(runtime IN ('systemd','docker','kube')),
  ref TEXT NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL,
  run_user TEXT NOT NULL DEFAULT '', run_group TEXT NOT NULL DEFAULT '',
  program TEXT NOT NULL DEFAULT '',
  monitor TEXT NOT NULL,
  dirs TEXT NOT NULL,
  updated_at INTEGER NOT NULL);`

const regCols = `name,home,grp,origin,runtime,ref,installed,revision,run_user,run_group,program,monitor,dirs,updated_at`

func scanRegistration(sc interface{ Scan(...any) error }) (machine.Service, error) {
	var s machine.Service
	var runtime, ref, mon, dirs string
	if err := sc.Scan(&s.Name, &s.Home, &s.Group, &s.Origin, &runtime, &ref, &s.Installed, &s.Revision, &s.RunUser, &s.RunGroup, &s.Program, &mon, &dirs, &s.UpdatedAt); err != nil {
		return s, notFound(err)
	}
	if err := jsonstrict.Decode([]byte(ref), &s.Ref); err != nil || s.Ref.Kind != runtime {
		return s, fmt.Errorf("corrupt runtime reference of service %s", s.Name)
	}
	if err := jsonstrict.Decode([]byte(mon), &s.Monitor); err != nil {
		return s, fmt.Errorf("corrupt monitor of service %s: %w", s.Name, err)
	}
	if err := jsonstrict.Decode([]byte(dirs), &s.Dirs); err != nil {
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
	ref, err := json.Marshal(s.Ref)
	if err != nil {
		return err
	}
	if _, err := t.exec(`INSERT INTO services(`+regCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(name) DO UPDATE SET home=excluded.home,grp=excluded.grp,origin=excluded.origin,runtime=excluded.runtime,ref=excluded.ref,installed=excluded.installed,
revision=excluded.revision,run_user=excluded.run_user,run_group=excluded.run_group,program=excluded.program,
monitor=excluded.monitor,dirs=excluded.dirs,updated_at=excluded.updated_at`,
		s.Name, s.Home, s.Group, s.Origin, s.Ref.Kind, string(ref), s.Installed, s.Revision, s.RunUser, s.RunGroup, s.Program, string(mon), string(dirs), s.UpdatedAt); err != nil {
		return err
	}
	return nil
}

// DeleteRegistration deletes the registration (its bindings go with it).
func (t *txn) DeleteRegistration(name string) error {
	_, err := t.exec(`DELETE FROM services WHERE name=?`, name)
	return err
}
