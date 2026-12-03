package pgtest

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) { os.Exit(Run(m)) }

func TestArranqueYDatos(t *testing.T) {
	s := Get(t)
	if s.Port == 0 || s.Port == 5432 {
		t.Fatalf("puerto %d", s.Port)
	}
	if got := s.MustAdmin(t, "SELECT count(*) FROM public.clientes;"); got != "4" {
		t.Fatal(got)
	}
	if s.SystemID == "" || s.Version == "" {
		t.Fatal("huella")
	}
	t.Logf("contenedor %s puerto %d versión %s system_id %s", s.Name, s.Port, s.Version, s.SystemID)
}
