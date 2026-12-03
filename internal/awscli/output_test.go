package awscli

import (
	"strings"
	"testing"
)

func TestSecretOutput(t *testing.T) {
	for name, want := range map[string]bool{"ec2 create-key-pair": true, "apigateway create-api-key": true, "ssm send-command": false, "ecs update-service": false} {
		svc, op, _ := strings.Cut(name, " ")
		if got := SecretOutput(Command{Service: svc, Operation: op}); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestScrubOutput(t *testing.T) {
	in := `{"Items":[{"Name":"a","ClientSecret":"s1","SecretArn":"arn:x"}],"Credentials":{"AccessKeyId":"x"},"NextToken":"n","Count":3}`
	out, n := ScrubOutput([]byte(in))
	s := string(out)
	if n != 2 || strings.Contains(s, "s1") || strings.Contains(s, "AccessKeyId") {
		t.Fatalf("%d %s", n, s)
	}
	for _, keep := range []string{`"SecretArn":"arn:x"`, `"NextToken":"n"`, `"Count":3`} {
		if !strings.Contains(s, keep) {
			t.Errorf("falta %s en %s", keep, s)
		}
	}
	if out, n := ScrubOutput([]byte(`{"ok":true}`)); n != 0 || string(out) != `{"ok":true}` {
		t.Errorf("%d %s", n, out)
	}
	if out, n := ScrubOutput([]byte("no es json")); n != 0 || string(out) != "no es json" {
		t.Errorf("%d %s", n, out)
	}
}
