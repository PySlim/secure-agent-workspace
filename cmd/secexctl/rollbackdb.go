package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"example.com/secure-executor/internal/dbops"
	"example.com/secure-executor/internal/ops"
)

const dbOpsDir = stateDir + "/" + dbops.DirName

type dbItem struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// dbInventory devuelve nombre y hash de cada archivo de operations-db/ (solo lectura). fs.ErrNotExist si no existe.
func (e *Env) dbInventory() ([]dbItem, error) {
	ents, err := os.ReadDir(e.P(dbOpsDir))
	if err != nil {
		return nil, err
	}
	var out []dbItem
	for _, x := range ents {
		it := dbItem{Name: x.Name()}
		if x.Type().IsRegular() {
			if it.SHA256, err = sha256File(filepath.Join(e.P(dbOpsDir), x.Name())); err != nil {
				return nil, err
			}
		} else {
			it.SHA256 = "no-regular"
		}
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// dbBlockers: operaciones de bases de datos cuyo estado impide volver a una versión anterior de forma segura. Se BLOQUEA ante
// operaciones pendientes vigentes, en ejecución o indeterminadas sin conciliar, y ante cualquier estado incierto (registro
// ilegible, manipulado, de estado desconocido, temporales de una escritura interrumpida o contenido ajeno). Nada se modifica.
func (e *Env) dbBlockers() ([]blocker, error) { return e.dbBlockersFor("") }

// dbBlockersFor is dbBlockers limited to one connection id ("" = all). Unreadable or unrecognised records always block,
// because they may belong to that connection.
func (e *Env) dbBlockersFor(connID string) ([]blocker, error) {
	ents, err := os.ReadDir(e.P(dbOpsDir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot check operations-db/ (%w): run as root", err)
	}
	var out []blocker
	now := e.Now()
	for _, d := range ents {
		name := d.Name()
		if !d.Type().IsRegular() || !strings.HasSuffix(name, ".dbop.json") || !dbops.ValidID(strings.TrimSuffix(name, ".dbop.json")) {
			out = append(out, blocker{name, "?", "unrecognized content in operations-db/ (interrupted write?): uncertain state"})
			continue
		}
		id := strings.TrimSuffix(name, ".dbop.json")
		b, err := os.ReadFile(filepath.Join(e.P(dbOpsDir), name))
		if err != nil {
			return nil, fmt.Errorf("cannot read record %s: %w", id, err)
		}
		var r dbops.Record
		if json.Unmarshal(b, &r) != nil || r.Schema != dbops.Schema || r.ID != id {
			out = append(out, blocker{id, "?", "unreadable record or inconsistent schema/ID: uncertain state"})
			continue
		}
		if connID != "" && r.ConnectionID != connID {
			continue
		}
		switch r.State {
		case ops.Executing:
			out = append(out, blocker{id, string(r.State), "write in progress: its result would be lost"})
		case ops.Pending:
			if r.ExpiresAt.IsZero() || now.Before(r.ExpiresAt) {
				out = append(out, blocker{id, string(r.State), "still pending: approve it, reject it or wait for it to expire"})
			}
		case ops.Indeterminate:
			if r.Reconciled == nil {
				out = append(out, blocker{id, string(r.State), "indeterminate and not reconciled: reconcile it before rolling back"})
			}
		case ops.Executed, ops.Failed, ops.Rejected, ops.Canceled, ops.Expired, ops.Stale:
		default: // incluye tampered y cualquier estado desconocido
			out = append(out, blocker{id, string(r.State), "state not allowed for a rollback (tampered or unknown)"})
		}
	}
	return out, nil
}

// guardDBRollback devuelve un error si el rollback no es seguro respecto a las operaciones de bases de datos.
func (e *Env) guardDBRollback() error {
	bl, err := e.dbBlockers()
	if err != nil {
		return err
	}
	if len(bl) == 0 {
		return nil
	}
	var parts []string
	for _, b := range bl {
		parts = append(parts, fmt.Sprintf("%s [%s]: %s", b.ID, b.State, b.Why))
	}
	return fmt.Errorf("rollback BLOCKED by database operations (nothing was changed and no operation was altered):\n  %s", strings.Join(parts, "\n  "))
}

// verifyDBInventory comprueba que operations-db/ es idéntico a un inventario previo.
func (e *Env) verifyDBInventory(before []dbItem) error {
	after, err := e.dbInventory()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(after) != len(before) {
		return fmt.Errorf("operations-db/ changed during the operation (%d → %d files)", len(before), len(after))
	}
	for i := range before {
		if before[i] != after[i] {
			return fmt.Errorf("operations-db/%s changed during the operation", before[i].Name)
		}
	}
	return nil
}
