package awscli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseRejects(t *testing.T) {
	cases := []struct {
		svc, op string
		args    []string
		want    string
	}{
		{"Logs", "describe-log-groups", nil, "servicio"},
		{"logs", "Describe", nil, "operación"},
		{"configure", "list", nil, "comando local"},
		{"sts", "assume-role", nil, "get-caller-identity"},
		{"s3", "cp", nil, "solo está disponible"},
		{"ecs", "describe-services", []string{"--endpoint-url", "x"}, "--endpoint-url"},
		{"ecs", "describe-services", []string{"--profile=x"}, "--profile"},
		{"ecs", "describe-services", []string{"--region", "eu-west-1"}, "--region"},
		{"ecs", "describe-services", []string{"--cli-input-json", "{}"}, "--cli-input-json"},
		{"ecs", "describe-services", []string{"--cli-whatever"}, "--cli-whatever"},
		{"ssm", "describe-parameters", []string{"--with-decryption"}, "--with-decryption"},
		{"ecs", "describe-services", []string{"--services", "file:///etc/passwd"}, "file://"},
		{"ecs", "describe-services", []string{"--services", "FileB://x"}, "fileb://"},
		{"ecs", "describe-services", []string{"--x", "a=@=file://y"}, "file://"},
		{"ecs", "describe-services", []string{"loose"}, "--nombre valor"},
		{"ecs", "describe-services", []string{"--Bad"}, "nombre de opción"},
		{"ecs", "describe-services", []string{"--a", "x\x00y"}, "nulo"},
	}
	for _, c := range cases {
		_, err := Parse(c.svc, c.op, c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Parse(%s %s %q) = %v; quería un error con %q", c.svc, c.op, c.args, err, c.want)
		}
	}
}

func TestParseAccepts(t *testing.T) {
	for _, c := range []struct {
		svc, op string
		args    []string
	}{
		{"ecs", "describe-services", []string{"--cluster", "main", "--services", "api", "worker"}},
		{"logs", "filter-log-events", []string{"--log-group-name", "/ecs/api", "--filter-pattern", "ERROR", "--max-items", "50"}},
		{"s3", "ls", []string{"s3://bucket/prefix/"}},
		{"sts", "get-caller-identity", nil},
		{"sqs", "get-queue-attributes", []string{"--queue-url", "https://sqs.us-east-2.amazonaws.com/123456789012/q", "--attribute-names", "All"}},
		{"ec2", "describe-instances", []string{"--query=Reservations[].Instances[].InstanceId"}},
	} {
		if _, err := Parse(c.svc, c.op, c.args); err != nil {
			t.Errorf("Parse(%s %s %q): %v", c.svc, c.op, c.args, err)
		}
	}
}

func TestIsRead(t *testing.T) {
	reads := []string{"ecs describe-services", "logs filter-log-events", "cloudtrail lookup-events", "s3 ls", "sts get-caller-identity", "rds describe-db-instances", "logs start-query", "logs get-query-results"}
	notReads := []string{"ecs update-service", "secretsmanager get-secret-value", "ssm get-parameters", "ecr get-login-password", "lambda invoke", "eks get-token", "apigateway test-invoke-method", "s3api get-object"}
	for _, n := range reads {
		svc, op, _ := strings.Cut(n, " ")
		if !IsRead(Command{Service: svc, Operation: op}) {
			t.Errorf("%s debería ser lectura", n)
		}
	}
	for _, n := range notReads {
		svc, op, _ := strings.Cut(n, " ")
		if IsRead(Command{Service: svc, Operation: op}) {
			t.Errorf("%s NO debería ser lectura", n)
		}
	}
}

func TestValidWriteName(t *testing.T) {
	for _, ok := range []string{"ecs update-service", "cloudwatch put-metric-alarm", "autoscaling set-desired-capacity"} {
		if err := ValidWriteName(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"ecs", "ecs describe-services", "iam create-access-key", "sts assume-role", "s3 rm", "kms decrypt", "secretsmanager put-secret-value", "ECS update-service", "secretsmanager get-secret-value"} {
		if ValidWriteName(bad) == nil {
			t.Errorf("%s debería rechazarse", bad)
		}
	}
}

func TestAnyWrite(t *testing.T) {
	if err := ValidWriteName(AnyWrite); err != nil {
		t.Fatal(err)
	}
	if got := SortedWrites([]string{"ecs update-service", AnyWrite}); len(got) != 1 || got[0] != AnyWrite {
		t.Errorf("SortedWrites con «*»: %v", got)
	}
	any := []string{AnyWrite}
	for _, ok := range [][2]string{{"ssm", "send-command"}, {"ecs", "update-service"}, {"ec2", "start-instances"}, {"s3api", "put-object"}} {
		if !WriteAllowed(any, Command{Service: ok[0], Operation: ok[1]}) {
			t.Errorf("%v debería admitirse con «*»", ok)
		}
	}
	for _, bad := range [][2]string{
		{"ec2", "describe-instances"}, {"ssm", "get-parameter"}, {"secretsmanager", "get-secret-value"}, // lecturas
		{"iam", "create-access-key"}, {"iam", "attach-role-policy"}, {"sts", "assume-role"}, {"kms", "decrypt"},
		{"secretsmanager", "put-secret-value"}, {"organizations", "create-account"}, {"sso-admin", "create-permission-set"},
		{"configure", "set"}, {"s3", "rm"},
	} {
		if WriteAllowed(any, Command{Service: bad[0], Operation: bad[1]}) {
			t.Errorf("%v no debería admitirse ni con «*»", bad)
		}
	}
	list := []string{"ecs update-service"}
	if !WriteAllowed(list, Command{Service: "ecs", Operation: "update-service"}) || WriteAllowed(list, Command{Service: "ssm", Operation: "send-command"}) {
		t.Error("lista explícita")
	}
}

type call struct{ argv, env []string }

func fakeAWS(t *testing.T, calls *[]call, final func(argv []string) ([]byte, []byte, int, error)) func(context.Context, string, []string, []string) ([]byte, []byte, int, error) {
	return func(ctx context.Context, bin string, argv, env []string) ([]byte, []byte, int, error) {
		*calls = append(*calls, call{argv, env})
		if argv[0] == "sts" && argv[1] == "assume-role" {
			b, _ := json.Marshal(map[string]any{"Credentials": map[string]any{
				"AccessKeyId": "ASIATESTTESTTEST", "SecretAccessKey": "sessionsecret", "SessionToken": "sessiontoken",
				"Expiration": time.Now().Add(15 * time.Minute)}})
			return b, nil, 0, nil
		}
		return final(argv)
	}
}

func envHas(env []string, kv string) bool {
	for _, e := range env {
		if e == kv {
			return true
		}
	}
	return false
}

func TestCallAssumesRoleAndIsolates(t *testing.T) {
	var calls []call
	var registered []string
	r := NewRunner("aws", 10, time.Second, func(s string) { registered = append(registered, s) })
	r.WithExec(fakeAWS(t, &calls, func(argv []string) ([]byte, []byte, int, error) {
		return []byte(`{"services":[1,2,3,4,5,6]}`), nil, 0, nil
	}))
	base := Creds{AccessKeyID: "AKIABASEBASEBASE", SecretAccessKey: "basesecret"}
	tg := Target{Region: "us-east-1", RoleARN: "arn:aws:iam::123456789012:role/ws-acme-qa-read", Session: "secex-abc"}
	c, _ := Parse("ecs", "describe-services", []string{"--cluster", "main"})
	res, err := r.Call(context.Background(), base, tg, c)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Stdout) != 10 {
		t.Errorf("salida no truncada al límite: %q", res.Stdout)
	}
	if len(calls) != 2 {
		t.Fatalf("llamadas = %d, quería assume-role + la llamada", len(calls))
	}
	a := calls[0]
	if !envHas(a.env, "AWS_ACCESS_KEY_ID=AKIABASEBASEBASE") || !strings.Contains(strings.Join(a.argv, " "), "--role-session-name secex-abc") {
		t.Errorf("assume-role sin la credencial base o sin nombre de sesión: %v", a.argv)
	}
	b := calls[1]
	for _, kv := range []string{"AWS_ACCESS_KEY_ID=ASIATESTTESTTEST", "AWS_SESSION_TOKEN=sessiontoken", "AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null", "AWS_EC2_METADATA_DISABLED=true"} {
		if !envHas(b.env, kv) {
			t.Errorf("la llamada no tiene %s", kv)
		}
	}
	for _, e := range b.env {
		if strings.Contains(e, "basesecret") {
			t.Error("la llamada recibió la credencial base")
		}
	}
	got := strings.Join(b.argv, " ")
	if got != "ecs describe-services --cluster main --region us-east-1 --output json --no-paginate" {
		t.Errorf("argv = %q", got)
	}
	if len(registered) != 2 {
		t.Errorf("secretos de sesión registrados = %v", registered)
	}
	// segunda llamada: reutiliza las credenciales de rol
	if _, err := r.Call(context.Background(), base, tg, c); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 {
		t.Errorf("no reutilizó la sesión del rol: %d llamadas", len(calls))
	}
}

func TestAssumeFailure(t *testing.T) {
	r := NewRunner("aws", 0, time.Second, nil).WithExec(func(ctx context.Context, bin string, argv, env []string) ([]byte, []byte, int, error) {
		return nil, []byte("An error occurred (AccessDenied) when calling the AssumeRole operation\nmore"), 254, nil
	})
	c, _ := Parse("sts", "get-caller-identity", nil)
	_, err := r.Call(context.Background(), Creds{AccessKeyID: "AKIAX", SecretAccessKey: "s"}, Target{Region: "us-east-1", RoleARN: "arn:aws:iam::123456789012:role/r"}, c)
	if !errors.Is(err, ErrAssume) || !strings.Contains(err.Error(), "AccessDenied") || strings.Contains(err.Error(), "more") {
		t.Errorf("err = %v", err)
	}
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		res  Result
		err  error
		want Outcome
	}{
		{Result{ExitCode: 0}, nil, Applied},
		{Result{ExitCode: 254}, nil, NotApplied},
		{Result{ExitCode: 252}, nil, NotApplied},
		{Result{ExitCode: 255}, nil, Uncertain},
		{Result{ExitCode: 0, TimedOut: true}, nil, Uncertain},
		{Result{}, errors.New("boom"), Uncertain},
	} {
		if got := Classify(c.res, c.err); got != c.want {
			t.Errorf("Classify(%+v, %v) = %v; quería %v", c.res, c.err, got, c.want)
		}
	}
}

// TestOneDeadlineForRoleAndCall: the connection's time limit bounds assuming the role and the call together, also
// when it equals the runner's own limit (an aws connection at the 60 s cap); before, each step got the whole limit.
func TestOneDeadlineForRoleAndCall(t *testing.T) {
	var calls []call
	var deadline time.Time
	r := NewRunner("aws", 0, time.Hour, nil).WithExec(func(ctx context.Context, bin string, argv, env []string) ([]byte, []byte, int, error) {
		if argv[0] == "sts" && argv[1] == "assume-role" {
			time.Sleep(30 * time.Millisecond) // a slow assume-role
		} else {
			deadline, _ = ctx.Deadline()
		}
		return fakeAWS(t, &calls, func([]string) ([]byte, []byte, int, error) { return []byte(`{}`), nil, 0, nil })(ctx, bin, argv, env)
	})
	c, _ := Parse("ecs", "describe-services", []string{"--cluster", "main"})
	start := time.Now()
	if _, err := r.CallWithLimits(context.Background(), Creds{AccessKeyID: "AKIAX", SecretAccessKey: "s"},
		Target{Region: "us-east-1", RoleARN: "arn:aws:iam::123456789012:role/r"}, c, 0, time.Hour); err != nil {
		t.Fatal(err)
	}
	if deadline.IsZero() || deadline.After(start.Add(time.Hour+10*time.Millisecond)) {
		t.Errorf("the call's deadline is %v after the start: assuming the role did not count against the limit", deadline.Sub(start))
	}
}
