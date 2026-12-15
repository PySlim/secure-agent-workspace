package oracle

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
	"example.com/secure-executor/internal/secrets"
)

// silentListener acepta TCP y nunca responde: la apertura de la conexión no termina.
func silentListener(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	})
	return l.Addr().(*net.TCPAddr).Port
}

// Agotar el plazo al ABRIR la conexión es connect_timeout, nunca statement_timeout: no se llegó a ejecutar nada.
func TestPlazoAgotadoAlConectarNoEsStatementTimeout(t *testing.T) {
	conn := connections.Connection{ID: "ora-1", Alias: "ora-dev", Engine: connections.Oracle, Enabled: true, Host: "127.0.0.1",
		Port: silentListener(t), ServiceName: "S", Environment: connections.EnvDev, Read: connections.Credential{User: "u", Secret: "pw"},
		TLS: connections.TLS{Mode: connections.TLSDisable}, Limits: connections.Caps}
	c := New(Options{Catalog: &connections.Catalog{Connections: []connections.Connection{conn}}, Red: secrets.New()})
	for _, op := range []connector.Op{OpTest, OpQuery} {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		start := time.Now()
		_, f := c.Read(ctx, connector.Target{ID: conn.ID}, func() (string, error) { return "secreto-de-prueba", nil },
			connector.ReadRequest{Op: op, Params: map[string]string{"sql": "SELECT 1 FROM dual"}})
		cancel()
		if f == nil || f.Tag != ErrConnectTimeout {
			t.Fatalf("%s: se esperaba %s, llegó %v", op, ErrConnectTimeout, f)
		}
		if d := time.Since(start); d > 400*time.Millisecond+hardGrace+time.Second {
			t.Fatalf("%s: el plazo del llamador no se respetó (%v)", op, d)
		}
	}
}

func TestClasificacionDeFallosAlConectar(t *testing.T) {
	c := New(Options{Red: secrets.New()})
	live := context.Background()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, tc := range map[string]struct {
		ctx      context.Context
		err      error
		timedOut bool
		want     string
	}{
		"plazo de la apertura":                {live, errors.New("use of closed network connection"), true, ErrConnectTimeout},
		"plazo en el error":                   {live, fmt.Errorf("dial: %w", context.DeadlineExceeded), false, ErrConnectTimeout},
		"timeout de red":                      {live, &net.OpError{Op: "dial", Err: timeoutErr{}}, false, ErrConnectTimeout},
		"cancelado por el llamador":           {canceled, errors.New("use of closed network connection"), true, ErrCanceled},
		"rechazado sin plazo (no es timeout)": {live, errors.New("connection refused"), false, ErrConnectFailed},
	} {
		if f := c.classifyConnect(tc.ctx, tc.err, tc.timedOut); f == nil || f.Tag != tc.want {
			t.Errorf("%s: %v", name, f)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }
