package awsconn

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"example.com/secure-executor/internal/awscli"
	"example.com/secure-executor/internal/awstf"
	"example.com/secure-executor/internal/connector"
)

// CloudTrailDelay is how long CloudTrail may take to show an event (AWS: typically 5 minutes, at most 15). Before it
// has passed, finding nothing proves nothing.
const CloudTrailDelay = 20 * time.Minute

// trailEvent is the part of a CloudTrail event the check reads.
type trailEvent struct {
	EventName string `json:"eventName"`
	EventTime string `json:"eventTime"`
	ReadOnly  bool   `json:"readOnly"`
	ErrorCode string `json:"errorCode"`
}

// Verify checks in CloudTrail what an indeterminate AWS operation did. Every operation runs in its own role session,
// «secex-<operation id>», so the events of that session are exactly what the operation did: a successful change
// (not read-only, no error code) means it was applied; no event at all, once CloudTrail has had time to show it,
// means it was not. The lookup runs with the connection's READ role (ReadOnlyAccess includes cloudtrail:LookupEvents);
// anything else (no permission, CloudTrail unreachable, too early) is inconclusive and the operator attests.
func (c *Connector) Verify(ctx context.Context, t connector.Target, key connector.Secret, e connector.Evidence) (connector.Proof, error) {
	conn, ok := c.conn(t)
	if !ok || e.OpID == "" || e.From.IsZero() || e.To.IsZero() || (e.Kind != Kind && e.Kind != awstf.Kind) {
		return inconclusive("no operation, connection or time window to look up"), nil
	}
	session := "secex-" + e.OpID
	region := conn.AWS.Region
	if e.Kind == Kind {
		if p, err := ParsePayload(e.Body); err == nil && p.Region != "" {
			region = p.Region
		}
	}
	now := c.now()
	from, to := e.From.Add(-2*time.Minute), e.To.Add(5*time.Minute)
	if to.After(now) {
		to = now
	}
	secret, err := key()
	if err != nil {
		return inconclusive("the connection's credential is not available"), nil
	}
	cmd, err := awscli.Parse("cloudtrail", "lookup-events", []string{
		"--lookup-attributes", "AttributeKey=Username,AttributeValue=" + session,
		"--start-time", from.UTC().Format(time.RFC3339), "--end-time", to.UTC().Format(time.RFC3339),
		"--max-items", "50"})
	if err != nil {
		return connector.Proof{}, err
	}
	sess := "secex-verify-" + e.OpID
	if len(sess) > 64 {
		sess = sess[:64]
	}
	res, err := c.runner(conn).CallWithLimits(ctx, awscli.Creds{AccessKeyID: conn.Read.User, SecretAccessKey: secret},
		awscli.Target{Region: region, RoleARN: conn.AWS.ReadRoleARN, Session: sess}, cmd, 1<<20,
		time.Duration(conn.Limits.StatementTimeoutMs)*time.Millisecond)
	switch {
	case err != nil:
		return inconclusive("CloudTrail could not be queried with the connection's read role (" + firstWords(err.Error()) + ")"), nil
	case res.TimedOut || res.ExitCode != 0 || res.Truncated:
		return inconclusive("CloudTrail could not be queried with the connection's read role (" + firstWords(res.Stderr) + ")"), nil
	}
	var out struct {
		Events []struct {
			CloudTrailEvent string `json:"CloudTrailEvent"`
		} `json:"Events"`
	}
	if err := json.Unmarshal(res.Stdout, &out); err != nil {
		return inconclusive("CloudTrail's answer could not be read"), nil
	}
	reads, failed := 0, 0
	for _, raw := range out.Events {
		var ev trailEvent
		if json.Unmarshal([]byte(raw.CloudTrailEvent), &ev) != nil {
			return inconclusive("CloudTrail's answer could not be read"), nil
		}
		switch {
		case ev.ReadOnly:
			reads++
		case ev.ErrorCode != "":
			failed++
		default:
			return connector.Proof{State: connector.ProofApplied, Note: fmt.Sprintf(
				"CloudTrail (%s): session %s made %s at %s and AWS accepted it", region, session, ev.EventName, ev.EventTime)}, nil
		}
	}
	window := from.UTC().Format("2006-01-02 15:04") + "–" + to.UTC().Format("15:04") + " UTC"
	if wait := e.To.Add(CloudTrailDelay); now.Before(wait) {
		return inconclusive(fmt.Sprintf("CloudTrail may not show the call yet: check again after %s UTC", wait.UTC().Format("15:04"))), nil
	}
	note := fmt.Sprintf("CloudTrail (%s): no change by session %s, %s", region, session, window)
	if failed > 0 || reads > 0 {
		note += fmt.Sprintf(" (%d rejected by AWS, %d reads)", failed, reads)
	}
	return connector.Proof{State: connector.ProofNotApplied, Note: note}, nil
}

func inconclusive(why string) connector.Proof {
	return connector.Proof{State: connector.ProofInconclusive, Note: why}
}

// firstWords keeps an error short and on one line for a note.
func firstWords(s string) string {
	for i, r := range s {
		if r == '\n' {
			s = s[:i]
			break
		}
	}
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}
