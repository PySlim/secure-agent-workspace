package connector

import (
	"context"
	"strings"
	"testing"
)

// fake es un conector mínimo: demuestra que el contrato es implementable sin Brevo.
type fake struct{ d Descriptor }

func (f fake) Descriptor() Descriptor { return f.d }
func (fake) Read(context.Context, Target, Secret, ReadRequest) (ReadResult, *Failure) {
	return ReadResult{Body: map[string]any{"ok": true}}, nil
}
func (fake) Classify([]byte) (Op, *Failure) { return "fake.write", nil }
func (fake) Prepare(context.Context, Target, Secret, []byte) (Prepared, *Failure) {
	return Prepared{Kind: "write", Body: []byte(`{}`)}, nil
}
func (fake) Execute(context.Context, Target, Secret, Approved) Outcome {
	return Outcome{Result: Executed}
}
func (fake) Verify(context.Context, Target, Secret, Evidence) (Proof, error) {
	return Proof{State: ProofNotApplied}, nil
}

var _ Connector = fake{}

func okDesc(engine string, reads, writes []Op) Descriptor {
	return Descriptor{Engine: engine, Label: strings.ToUpper(engine), Reads: reads, Writes: writes}
}

func TestDescriptorValidate(t *testing.T) {
	good := okDesc("fakedb", []Op{"fake.read"}, []Op{"fake.write"})
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]Descriptor{
		"motor vacío":           okDesc("", []Op{"a.b"}, nil),
		"motor con mayúscula":   okDesc("Brevo", []Op{"a.b"}, nil),
		"sin etiqueta":          {Engine: "x1", Reads: []Op{"a.b"}},
		"operación sin punto":   okDesc("fakedb", []Op{"leer"}, nil),
		"operación con espacio": okDesc("fakedb", []Op{"a.b c"}, nil),
		"repetida":              okDesc("fakedb", []Op{"a.b"}, []Op{"a.b"}),
		"sin operaciones":       okDesc("fakedb", nil, nil),
	}
	for name, d := range bad {
		if d.Validate() == nil {
			t.Errorf("%s: debía rechazarse", name)
		}
	}
}

func TestDescriptorOpsEIsWrite(t *testing.T) {
	d := okDesc("fakedb", []Op{"fake.read", "fake.list"}, []Op{"fake.write"})
	if got := d.Ops(); len(got) != 3 || got[0] != "fake.list" || got[2] != "fake.write" {
		t.Fatalf("%v", got)
	}
	if !d.IsWrite("fake.write") || d.IsWrite("fake.read") || d.IsWrite("nada.x") {
		t.Fatal("IsWrite")
	}
}

func TestRegistryRechazaDuplicadosYSolapes(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(fake{okDesc("fakedb", []Op{"fake.read"}, []Op{"fake.write"})}); err != nil {
		t.Fatal(err)
	}
	if r.Register(fake{okDesc("fakedb", []Op{"otra.read"}, nil)}) == nil {
		t.Fatal("motor repetido")
	}
	if r.Register(fake{okDesc("otrodb", []Op{"fake.read"}, nil)}) == nil {
		t.Fatal("una operación solo puede pertenecer a un motor")
	}
	if r.Register(fake{okDesc("BAD", []Op{"x.y"}, nil)}) == nil {
		t.Fatal("descriptor inválido")
	}
	if err := r.Register(fake{okDesc("otrodb", []Op{"otro.read"}, nil)}); err != nil {
		t.Fatal(err)
	}
	if e, ok := r.OwnerOf("otro.read"); !ok || e != "otrodb" {
		t.Fatal("OwnerOf")
	}
	if _, ok := r.OwnerOf("nada.x"); ok {
		t.Fatal("OwnerOf inexistente")
	}
	if c, ok := r.Get("fakedb"); !ok || c.Descriptor().Engine != "fakedb" {
		t.Fatal("Get")
	}
	if es := r.Engines(); len(es) != 2 || es[0] != "fakedb" || es[1] != "otrodb" {
		t.Fatalf("%v", es)
	}
}

func TestFailureText(t *testing.T) {
	if (&Failure{Status: 400, Msg: "invalid_request: x"}).Text() != "invalid_request: x" {
		t.Fatal("sin etiqueta el texto es Msg")
	}
	if (&Failure{Status: 409, Tag: "stale_base", Msg: "cambió"}).Text() != "stale_base: cambió" {
		t.Fatal("con etiqueta: «tag: msg»")
	}
	var err error = &Failure{Status: 500, Msg: "m"}
	if err.Error() != "m" {
		t.Fatal("Error()")
	}
}
