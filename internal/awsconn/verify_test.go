package awsconn

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/connections"
	"example.com/secure-executor/internal/connector"
)

// FICTITIOUS values (account 123456789012 from the AWS documentation).
const verifyCatalog = `{"version":1,"connections":[{"id":"conn-aws1","alias":"ejemplo-aws-qa","engine":"aws","project":"ejemplo",
 "environment":"qa","enabled":true,"credentials":{"read":{"user":"AKIAFAKEKEYID00001","secret":"awsk-ejemplo-qa"}},
 "aws":{"region":"us-east-2","account_id":"123456789012","read_role_arn":"arn:aws:iam::123456789012:role/ws-ejemplo-qa-read",
  "write_role_arn":"arn:aws:iam::123456789012:role/ws-ejemplo-qa-write","allowed_writes":["ssm send-command"]}}]}`

const opID = "9676e9ac93bf517baefef9f965d9b27d"

func trail(events ...map[string]any) []byte {
	out := []map[string]string{}
	for _, e := range events {
		b, _ := json.Marshal(e)
		out = append(out, map[string]string{"CloudTrailEvent": string(b)})
	}
	b, _ := json.Marshal(map[string]any{"Events": out})
	return b
}

type verifyRig struct {
	c     *Connector
	argv  [][]string
	reply func() ([]byte, []byte, int, error)
}

func newVerifyRig(t *testing.T, now time.Time) *verifyRig {
	t.Helper()
	cat, err := connections.Parse([]byte(verifyCatalog))
	if err != nil {
		t.Fatal(err)
	}
	r := &verifyRig{reply: func() ([]byte, []byte, int, error) { return trail(), nil, 0, nil }}
	run := awscli.NewRunner("aws", 0, time.Minute, nil).WithExec(func(ctx context.Context, bin string, argv, env []string) ([]byte, []byte, int, error) {
		r.argv = append(r.argv, argv)
		if argv[0] == "sts" {
			b, _ := json.Marshal(map[string]any{"Credentials": map[string]any{"AccessKeyId": "ASIAFAKEFAKEFAKE", "SecretAccessKey": "s",
				"SessionToken": "t", "Expiration": now.Add(15 * time.Minute)}})
			return b, nil, 0, nil
		}
		return r.reply()
	})
	r.c = New(Options{Catalog: cat, Runner: run, Now: func() time.Time { return now }})
	return r
}

func (r *verifyRig) verify(t *testing.T, finished time.Time) connector.Proof {
	t.Helper()
	body, _ := json.Marshal(Payload{ConnectionID: "conn-aws1", AccountID: "123456789012", Region: "us-east-2",
		RoleARN: "arn:aws:iam::123456789012:role/ws-ejemplo-qa-write", Command: awscli.Command{Service: "ssm", Operation: "send-command"}})
	pr, err := r.c.Verify(context.Background(), connector.Target{ID: "conn-aws1"}, func() (string, error) { return "secret", nil },
		connector.Evidence{Kind: Kind, Body: body, OpID: opID, From: finished.Add(-10 * time.Second), To: finished})
	if err != nil {
		t.Fatal(err)
	}
	return pr
}

func TestVerifyLooksUpTheOperationSessionWithTheReadRole(t *testing.T) {
	finished := time.Date(2026, 12, 7, 1, 42, 3, 0, time.UTC)
	r := newVerifyRig(t, finished.Add(time.Hour))
	pr := r.verify(t, finished)
	if pr.State != connector.ProofNotApplied || !strings.Contains(pr.Note, "secex-"+opID) {
		t.Fatalf("%+v", pr)
	}
	if len(r.argv) != 2 {
		t.Fatalf("calls: %v", r.argv)
	}
	assume, lookup := strings.Join(r.argv[0], " "), strings.Join(r.argv[1], " ")
	if !strings.Contains(assume, "role/ws-ejemplo-qa-read") {
		t.Errorf("the lookup must use the READ role: %s", assume)
	}
	for _, want := range []string{"cloudtrail lookup-events", "AttributeValue=secex-" + opID, "--start-time 2026-12-07T01:39:53Z",
		"--end-time 2026-12-07T01:47:03Z", "--region us-east-2"} {
		if !strings.Contains(lookup, want) {
			t.Errorf("lookup without %q: %s", want, lookup)
		}
	}
}

func TestVerifyOutcomes(t *testing.T) {
	finished := time.Date(2026, 12, 7, 1, 42, 3, 0, time.UTC)
	change := map[string]any{"eventName": "SendCommand", "eventTime": "2026-12-07T01:42:01Z", "readOnly": false}
	denied := map[string]any{"eventName": "SendCommand", "eventTime": "2026-12-07T01:42:01Z", "readOnly": false, "errorCode": "AccessDenied"}
	read := map[string]any{"eventName": "DescribeInstanceInformation", "readOnly": true}
	for _, c := range []struct {
		name   string
		after  time.Duration
		events []map[string]any
		exit   int
		want   string
		note   string
	}{
		{"accepted change", time.Hour, []map[string]any{read, change}, 0, connector.ProofApplied, "SendCommand"},
		{"accepted change, even early", time.Minute, []map[string]any{change}, 0, connector.ProofApplied, "SendCommand"},
		{"nothing, later", time.Hour, nil, 0, connector.ProofNotApplied, "no change"},
		{"only rejected and reads", time.Hour, []map[string]any{denied, read}, 0, connector.ProofNotApplied, "1 rejected by AWS, 1 reads"},
		{"nothing, too early", 5 * time.Minute, nil, 0, connector.ProofInconclusive, "check again after 02:02"},
		{"no permission", time.Hour, nil, 254, connector.ProofInconclusive, "read role"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newVerifyRig(t, finished.Add(c.after))
			r.reply = func() ([]byte, []byte, int, error) {
				if c.exit != 0 {
					return nil, []byte("An error occurred (AccessDeniedException) when calling the LookupEvents operation"), c.exit, nil
				}
				return trail(c.events...), nil, 0, nil
			}
			pr := r.verify(t, finished)
			if pr.State != c.want || !strings.Contains(pr.Note, c.note) {
				t.Errorf("%+v, want %s with %q", pr, c.want, c.note)
			}
		})
	}
}
