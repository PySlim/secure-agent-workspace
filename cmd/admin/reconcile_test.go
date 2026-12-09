package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const recID = "9676e9ac93bf517baefef9f965d9b27d"

// fakeExecutor serves the admin endpoints guided reconciliation uses, with a canned check result.
type fakeExecutor struct {
	sock      string
	verify    string // state the check returns
	mu        sync.Mutex
	reconcile []map[string]any
}

func newFakeExecutor(t *testing.T, verify string) *fakeExecutor {
	t.Helper()
	f := &fakeExecutor{sock: filepath.Join(newDir(t), "admin.sock"), verify: verify}
	l, err := net.Listen("unix", f.sock)
	if err != nil {
		t.Fatal(err)
	}
	detail := map[string]any{"opId": recID, "state": "indeterminate", "connection": "acme-aws-qa", "connectionId": "conn-0002",
		"project": "acme", "environment": "qa", "engine": "aws", "kind": "aws_call", "resource": "ssm send-command",
		"createdAt": "2026-12-07T01:41:53.797618256Z", "errorCode": "aws_timeout", "reconcileRequired": true,
		"requester": map[string]any{"name": "claude-acme"},
		"review":    map[string]any{"command": "aws ssm send-command --instance-ids i-0123456789abcdef0", "account": "123456789012", "region": "us-east-2"}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/v1/db-operations", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 1, "operations": []any{detail}})
	})
	mux.HandleFunc("GET /admin/v1/db-operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(detail)
	})
	mux.HandleFunc("POST /admin/v1/db-operations/{id}/verify", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"opId": recID, "state": f.verify, "note": "CloudTrail (us-east-2): no change by session secex-" + recID})
	})
	mux.HandleFunc("POST /admin/v1/db-operations/{id}/reconcile", func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &m)
		f.mu.Lock()
		f.reconcile = append(f.reconcile, m)
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"opId": recID, "reconcileRequired": false})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
}

func TestReconcileListsWhatHasAnUnknownResult(t *testing.T) {
	f := newFakeExecutor(t, "not_applied")
	t.Setenv("SECEX_RECONCILE_CMD", "ws reconcile")
	out, e, c := runAdmin(t, f.sock, false, "", "db-operations", "reconcile")
	if c != 0 || !strings.Contains(out, "9676e9ac  aws ssm send-command") || !strings.Contains(out, "ws reconcile 9676e9ac") {
		t.Fatalf("%d %q %q", c, out, e)
	}
}

func TestGuidedReconcileWhenTheExecutorCanTell(t *testing.T) {
	f := newFakeExecutor(t, "not_applied")
	// the first 8 characters are enough; one «y» records the executor's conclusion, not attested
	out, e, c := runAdmin(t, f.sock, true, "y\n", "db-operations", "reconcile", recID[:8])
	if c != 0 {
		t.Fatalf("%d %q %q", c, out, e)
	}
	for _, want := range []string{"UNKNOWN result", "aws_timeout (the AWS call ran out of time", "Checking in CloudTrail", "Conclusion: it was NOT applied", "✓ Reconciled 9676e9ac: not applied (checked by the executor)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if len(f.reconcile) != 1 || f.reconcile[0]["resolution"] != "not_applied" || f.reconcile[0]["attest"] != false || !strings.Contains(f.reconcile[0]["evidence"].(string), "CloudTrail") {
		t.Fatalf("%v", f.reconcile)
	}
	// anything but yes records nothing
	if _, _, c = runAdmin(t, f.sock, true, "\n", "db-operations", "reconcile", recID); c != 1 || len(f.reconcile) != 1 {
		t.Fatalf("%d %v", c, f.reconcile)
	}
}

func TestGuidedReconcileWhenItMustBeStated(t *testing.T) {
	f := newFakeExecutor(t, "inconclusive")
	in := "n\nNo SendCommand in ssm list-commands for the instance\nreconcile 9676e9ac not_applied\n"
	out, e, c := runAdmin(t, f.sock, true, in, "db-operations", "reconcile", recID)
	if c != 0 {
		t.Fatalf("%d %q %q", c, out, e)
	}
	for _, want := range []string{"cannot settle it by itself", "aws cloudtrail lookup-events --region us-east-2", "AttributeValue=secex-" + recID,
		"aws ssm list-commands", "on your own responsibility", "(stated by you)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if len(f.reconcile) != 1 || f.reconcile[0]["attest"] != true || f.reconcile[0]["resolution"] != "not_applied" {
		t.Fatalf("%v", f.reconcile)
	}
	// a wrong phrase records nothing
	if _, _, c = runAdmin(t, f.sock, true, "a\nlooked at the console of SSM\nreconcile x\n", "db-operations", "reconcile", recID); c != 1 || len(f.reconcile) != 1 {
		t.Fatalf("%d %v", c, f.reconcile)
	}
	// without a terminal, never
	if _, _, c = runAdmin(t, f.sock, false, in, "db-operations", "reconcile", recID); c != 3 {
		t.Fatalf("no tty: %d", c)
	}
}
