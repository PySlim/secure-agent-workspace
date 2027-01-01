package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"example.com/secure-executor/internal/auth"
	"example.com/secure-executor/internal/config"
	"example.com/secure-executor/internal/connections"
)

// ---------- autorización ----------

// requireAdmin exige AUTORIZACIÓN EFECTIVA para mutar la configuración de conexiones: euid 0 (en el sistema real, o cuando
// EnforceAdmin está activo) y que quien invoca vía sudo NO sea una identidad con rol de agente en la política (el agente no
// administra su propia configuración, aunque pudiera ejecutar root).
func (e *Env) requireAdmin() error {
	if err := e.requireRoot(); err != nil {
		return err
	}
	if e.SudoUID != "" {
		uid, err := strconv.ParseUint(e.SudoUID, 10, 32)
		if err != nil {
			return errors.New("invalid SUDO_UID")
		}
		pb, err := e.read(pathPolicy)
		if err == nil {
			if pol, perr := auth.Parse(pb); perr == nil {
				for _, i := range pol.Identities {
					if i.Role == auth.RoleAgent && uint64(i.UID) == uid {
						return fmt.Errorf("administrative operation denied: the identity «%s» is an agent; an agent does not manage connections or credentials", i.Name)
					}
				}
			}
		}
	}
	return nil
}

// requireRoot exige euid 0 (en el sistema real, o con EnforceAdmin). No mira SUDO_UID.
func (e *Env) requireRoot() error {
	if e.real() || e.EnforceAdmin {
		euid := os.Geteuid()
		if e.EUID != nil {
			euid = e.EUID()
		}
		if euid != 0 {
			return errors.New("administrative operation: root (sudo) is required; connections cannot be managed with ordinary privileges")
		}
	}
	return nil
}

// ---------- lectura de secretos y material (solo por canales protegidos: stdin o archivo) ----------

// readSecretLine lee UNA línea secreta (contraseña): no vacía, ≤ 1024 B, UTF-8 válido y sin caracteres de control.
func readSecretLine(file string, stdin io.Reader) (string, error) {
	b, err := readSource(file, stdin, 1024+2)
	if err != nil {
		return "", err
	}
	v := strings.TrimRight(string(b), "\r\n")
	for i := range b {
		b[i] = 0
	}
	if v == "" || len(v) > 1024 || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return "", errors.New("the password must be a single non-empty line of up to 1024 bytes, without control characters")
	}
	return v, nil
}

// readSource lee de un archivo (regular, sin seguir enlaces) o de stdin, con tope de tamaño (error si lo supera).
func readSource(file string, stdin io.Reader, max int) ([]byte, error) {
	var r io.Reader
	if file != "" {
		f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, fmt.Errorf("cannot open %s: %w", filepath.Base(file), unwrapPath(err))
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", filepath.Base(file))
		}
		r = f
	} else {
		r = stdin
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("the source is larger than %d bytes", max)
	}
	return b, nil
}

func unwrapPath(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

func readPEM(file, kind string) ([]byte, error) {
	b, err := readSource(file, nil, maxPEMBytes)
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(b, []byte("-----BEGIN ")) {
		return nil, fmt.Errorf("%s: the file is not in PEM format", kind)
	}
	if kind == "client key" && !bytes.Contains(b, []byte("PRIVATE KEY")) {
		return nil, errors.New("client key: it does not contain a PEM private key")
	}
	if kind == "client certificate" && bytes.Contains(b, []byte("PRIVATE KEY")) {
		return nil, errors.New("client certificate: the file contains a private key; give only the certificate")
	}
	return b, nil
}

// readWalletSource lee un directorio de wallet: solo archivos regulares con los nombres admitidos (nada de enlaces ni extras).
func readWalletSource(dir string) (map[string][]byte, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("wallet: %w", unwrapPath(err))
	}
	out := map[string][]byte{}
	for _, x := range ents {
		if !walletAllowed[x.Name()] {
			return nil, fmt.Errorf("wallet: file not allowed %q (only cwallet.sso, ewallet.p12, sqlnet.ora, tnsnames.ora)", x.Name())
		}
		b, err := readSource(filepath.Join(dir, x.Name()), nil, maxPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("wallet/%s: %w", x.Name(), err)
		}
		out[x.Name()] = b
	}
	if out["cwallet.sso"] == nil && out["ewallet.p12"] == nil {
		return nil, errors.New("wallet: cwallet.sso or ewallet.p12 is missing")
	}
	return out, nil
}

// ---------- documento connections.json que conserva todo lo que contiene ----------

type connsFile struct {
	Version     int
	Connections []json.RawMessage
	Extra       map[string]json.RawMessage
}

func (e *Env) loadConnsFile() (*connsFile, error) {
	b, err := e.read(pathConns)
	if err != nil {
		return nil, err
	}
	if _, err = connections.Parse(b); err != nil {
		return nil, fmt.Errorf("%s is invalid: %w", pathConns, err)
	}
	var raw map[string]json.RawMessage
	if err = json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	f := &connsFile{Extra: map[string]json.RawMessage{}}
	for k, v := range raw {
		switch k {
		case "version":
			err = json.Unmarshal(v, &f.Version)
		case "connections":
			err = json.Unmarshal(v, &f.Connections)
		default:
			f.Extra[k] = v
		}
		if err != nil {
			return nil, err
		}
	}
	return f, nil
}

func (f *connsFile) bytes() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(`{"version":`)
	buf.WriteString(strconv.Itoa(f.Version))
	buf.WriteString(`,"connections":`)
	cs, err := json.Marshal(f.Connections)
	if err != nil {
		return nil, err
	}
	buf.Write(cs)
	for _, k := range sortedKeys(f.Extra) {
		kb, _ := json.Marshal(k)
		buf.WriteByte(',')
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(f.Extra[k])
	}
	buf.WriteByte('}')
	var out bytes.Buffer
	if err := json.Indent(&out, buf.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	if _, err := connections.Parse(out.Bytes()); err != nil { // el catálogo resultante se valida con el analizador del servidor
		return nil, fmt.Errorf("the resulting connection catalog is invalid: %w", err)
	}
	return out.Bytes(), nil
}

func (f *connsFile) aliasIndex() (map[string]int, map[string]bool, error) {
	idx, ids := map[string]int{}, map[string]bool{}
	for i, r := range f.Connections {
		var h struct {
			ID    string `json:"id"`
			Alias string `json:"alias"`
		}
		if err := json.Unmarshal(r, &h); err != nil {
			return nil, nil, err
		}
		idx[h.Alias] = i
		ids[h.ID] = true
	}
	return idx, ids, nil
}

// ---------- alta ----------

type connAddOpts struct {
	Alias, ID, Engine, Project, Env, Host string
	Port                                  int
	Database, ServiceName, SID            string
	ReadUser, WriteUser                   string
	ReadPwFile, WritePwFile               string
	ReadPwStdin                           bool
	TLSMode, CAFile, CertFile, KeyFile    string
	WalletDir, WalletPwFile               string
	Schemas                               []string
	PDB, Instance, SysID                  string
	Limits                                map[string]int
	Enable                                bool
	GrantAgent                            []string
	GrantIdentity                         string // "" = e.Names.Worker
	Stdin                                 io.Reader
	Apply                                 bool
	// AWS (motor aws): región, cuenta, roles y escrituras permitidas. ReadUser = id de la clave de acceso.
	Region, AccountID, ReadRoleARN, WriteRoleARN, DeployRoleARN string
	AllowedWrites                                               []string
	Folders                                                     []string // motor mail: carpetas visibles
}

// canWrite: la conexión podrá escribir (credencial de escritura, o rol de escritura con operaciones en aws).
func (o connAddOpts) canWrite() bool {
	if o.Engine == connections.AWS {
		return o.WriteRoleARN != "" && len(o.AllowedWrites) > 0 || o.DeployRoleARN != ""
	}
	return o.WriteUser != ""
}

type connNames struct{ read, write, ca, cert, key, wallet, walletPw string }

func connNamesFor(alias string) connNames {
	b := "db_" + strings.ReplaceAll(alias, "-", "_")
	return connNames{b + "_read", b + "_write", b + "_ca", b + "_cert", b + "_key", b + "_wallet", b + "_walletpw"}
}

func (e *Env) nextConnID(ids map[string]bool) string {
	for i := 1; ; i++ {
		id := fmt.Sprintf("conn-%04d", i)
		if !ids[id] {
			return id
		}
	}
}

// grantOps traduce los nombres amigables a operaciones de política (por motor).
func grantOps(engine string, names []string, canWrite bool, env string) ([]string, error) {
	var out []string
	if engine == connections.AWS {
		for _, n := range names {
			switch strings.TrimSpace(n) {
			case "call":
				out = append(out, auth.OpAWSCall)
			case "terraform":
				if !canWrite || env == connections.EnvProd {
					return nil, errors.New("terraform on aws requires a deploy role and a non-production environment")
				}
				out = append(out, auth.OpAWSTF)
			case "change", "auto":
				if !canWrite || env == connections.EnvProd {
					return nil, errors.New("change/auto on aws require a write role with allowed operations and a non-production environment")
				}
				if n == "change" {
					out = append(out, auth.OpAWSChange)
				} else {
					out = append(out, auth.OpAWSAuto)
				}
			default:
				return nil, fmt.Errorf("operation %q does not apply to aws (call,change,auto,terraform)", n)
			}
		}
		return out, nil
	}
	if engine == connections.Mail {
		for _, n := range names {
			op, ok := map[string]string{"folders": auth.OpMailFolders, "search": auth.OpMailSearch, "get": auth.OpMailGet}[strings.TrimSpace(n)]
			if !ok {
				return nil, fmt.Errorf("operation %q does not apply to mail (folders,search,get)", n)
			}
			out = append(out, op)
		}
		return out, nil
	}
	for _, n := range names {
		switch strings.TrimSpace(n) {
		case "call":
			return nil, errors.New("call only applies to aws connections")
		case "test":
			out = append(out, auth.OpDBTest)
		case "schemas":
			out = append(out, auth.OpDBSchemaList)
		case "tables":
			out = append(out, auth.OpDBTableList)
		case "columns":
			out = append(out, auth.OpDBColumnList)
		case "query":
			if engine == connections.Oracle {
				out = append(out, auth.OpOraQuery)
			} else {
				out = append(out, auth.OpPGQuery)
			}
		case "change":
			if engine != connections.Postgres || !canWrite || env == connections.EnvProd {
				return nil, errors.New("--grant-agent change only applies to PostgreSQL with a write credential outside production (Oracle is read only in v0.3.0)")
			}
			out = append(out, auth.OpPGChange)
		case "auto":
			if engine != connections.Postgres || !canWrite || env == connections.EnvProd {
				return nil, errors.New("auto (automatic approval of writes) only applies to PostgreSQL with a write credential outside production")
			}
			out = append(out, auth.OpPGAuto)
		case "migrate", "migrate-auto":
			if engine != connections.Postgres || !canWrite || env == connections.EnvProd {
				return nil, errors.New("migrate/migrate-auto (migrations with DDL) only apply to PostgreSQL with a write credential outside production")
			}
			if n == "migrate" {
				out = append(out, auth.OpPGMigrate)
			} else {
				out = append(out, auth.OpPGMigrateAuto)
			}
		default:
			return nil, fmt.Errorf("unknown operation %q (test,schemas,tables,columns,query,change,auto,migrate,migrate-auto)", n)
		}
	}
	return out, nil
}

func (e *Env) connAdd(o connAddOpts) error {
	if err := e.requireAdmin(); err != nil {
		return err
	}
	if err := validateConnShape(o); err != nil {
		return err
	}
	if (o.WriteUser == "") != (o.WritePwFile == "") {
		return errors.New("the write credential requires --write-user and --write-password-file together")
	}
	// ---- secretos y material: solo por stdin o archivo; se leen y validan ANTES de cambiar nada ----
	if (o.ReadPwFile == "") == !o.ReadPwStdin || o.ReadUser == "" {
		return errors.New("give --read-user and exactly one of --read-password-file or --read-password-stdin (passwords are never passed as arguments)")
	}
	readPw, err := readSecretLine(o.ReadPwFile, o.Stdin)
	if err != nil {
		return fmt.Errorf("read password: %w", err)
	}
	var writePw string
	if o.WriteUser != "" {
		if writePw, err = readSecretLine(o.WritePwFile, nil); err != nil {
			return fmt.Errorf("write password: %w", err)
		}
		if writePw == readPw {
			return errors.New("read and write must use different credentials")
		}
	}
	nm := connNamesFor(o.Alias)
	pems := map[string][]byte{}
	for _, p := range []struct{ file, name, kind string }{{o.CAFile, nm.ca, "CA"}, {o.CertFile, nm.cert, "client certificate"}, {o.KeyFile, nm.key, "client key"}} {
		if p.file == "" {
			continue
		}
		b, err := readPEM(p.file, p.kind)
		if err != nil {
			return err
		}
		pems[p.name] = b
	}
	if (o.CertFile == "") != (o.KeyFile == "") {
		return errors.New("mTLS requires --client-cert-file and --client-key-file together")
	}
	var wallet map[string][]byte
	var walletPw string
	if o.WalletDir != "" {
		if o.Engine != connections.Oracle {
			return errors.New("--wallet-dir only applies to Oracle")
		}
		if wallet, err = readWalletSource(o.WalletDir); err != nil {
			return err
		}
		if o.WalletPwFile != "" {
			if walletPw, err = readSecretLine(o.WalletPwFile, nil); err != nil {
				return fmt.Errorf("wallet password: %w", err)
			}
		}
	} else if o.WalletPwFile != "" {
		return errors.New("--wallet-password-file requires --wallet-dir")
	}
	return e.connWrite(o, connSecrets{readPw: readPw, writePw: writePw, pems: pems, wallet: wallet, walletPw: walletPw})
}

// validateConnShape: reglas de forma y de política que no dependen del origen de los secretos (compartidas por «add» y «apply»).
func validateConnShape(o connAddOpts) error {
	if err := config.ValidateAlias(o.Alias); err != nil {
		return err
	}
	if o.Engine != connections.Postgres && o.Engine != connections.Oracle && o.Engine != connections.AWS && o.Engine != connections.Mail {
		return errors.New("--engine must be postgresql, oracle, aws or mail")
	}
	if (len(o.Folders) > 0) != (o.Engine == connections.Mail) {
		return errors.New("a mail connection needs its folders (connection propose --folder NAME, repeatable), and only mail has them")
	}
	if o.Engine == connections.Mail && (o.WriteUser != "" || o.Database != "" || len(o.Schemas) > 0) {
		return errors.New("a mail connection is read only and uses no database or schemas")
	}
	if o.Engine == connections.AWS {
		if o.Project == "" || o.Env == "" || o.Region == "" || o.AccountID == "" || o.ReadRoleARN == "" {
			return errors.New("connection add (aws): give --project, --env, --region, --account-id and --read-role-arn")
		}
		if o.Host != "" || o.Port != 0 || o.Database != "" || o.WriteUser != "" || o.TLSMode != "" || o.CAFile != "" || len(o.Schemas) > 0 {
			return errors.New("an aws connection uses no host, port, database, write user, TLS or schemas")
		}
		if o.Enable && o.Env == connections.EnvProd {
			return errors.New("a production connection starts DISABLED: add it, then enable it separately with «connection enable --prod-acknowledged»")
		}
		return nil
	}
	if o.Project == "" || o.Env == "" || o.Host == "" || o.Port == 0 {
		return errors.New("connection add: give --project, --env, --host and --port explicitly (the target is never inferred)")
	}
	if o.Enable && o.Env == connections.EnvProd {
		return errors.New("a production connection starts DISABLED: add it, then enable it separately with «connection enable --prod-acknowledged»")
	}
	if o.WriteUser != "" && o.Engine == connections.Oracle {
		return errors.New("Oracle is read only in v0.3.0: a write credential is not accepted")
	}
	if o.WriteUser != "" && o.Env == connections.EnvProd {
		return errors.New("write credentials are not accepted in production")
	}
	return nil
}

// connSecrets: material ya leído y validado (en memoria) que connWrite persiste con permisos 0600.
type connSecrets struct {
	readPw, writePw, walletPw string
	pems                      map[string][]byte
	wallet                    map[string][]byte
}

// connWrite escribe la conexión (secretos → wallet → catálogo → política) con respaldo, validación y reversión.
func (e *Env) connWrite(o connAddOpts, sec connSecrets) error {
	nm := connNamesFor(o.Alias)
	readPw, writePw, walletPw, pems, wallet := sec.readPw, sec.writePw, sec.walletPw, sec.pems, sec.wallet
	return e.mutateConfig("connection-add", o.Apply, func() error {
		cf, err := e.loadConnsFile()
		if isNotExist(err) {
			cf, err = &connsFile{Version: connections.SchemaVersion, Extra: map[string]json.RawMessage{}}, nil
		}
		if err != nil {
			return err
		}
		idx, ids, err := cf.aliasIndex()
		if err != nil {
			return err
		}
		if _, dup := idx[o.Alias]; dup {
			return fmt.Errorf("the alias %q already exists in the connection catalog (not overwritten)", o.Alias)
		}
		if cat, cerr := e.loadCatalog(); cerr == nil && cat.find(o.Alias) != nil {
			return fmt.Errorf("the alias %q already belongs to a Brevo account", o.Alias)
		}
		id := o.ID
		if id == "" {
			id = e.nextConnID(ids)
		}
		// ---- elemento del catálogo (referencias por NOMBRE; ningún secreto) ----
		el := connElement(o, id, nm, wallet != nil, walletPw != "")
		eb, err := json.Marshal(el)
		if err != nil {
			return err
		}
		cf.Connections = append(cf.Connections, eb)
		catBytes, err := cf.bytes() // valida con el analizador del servidor (prod, destino único, TLS, límites…)
		if err != nil {
			return err
		}
		// ---- nunca se sobrescribe material existente ----
		var targets []string
		targets = append(targets, credDir+"/"+nm.read)
		if o.WriteUser != "" {
			targets = append(targets, credDir+"/"+nm.write)
		}
		for n := range pems {
			targets = append(targets, credDir+"/"+n)
		}
		if walletPw != "" {
			targets = append(targets, credDir+"/"+nm.walletPw)
		}
		if wallet != nil {
			targets = append(targets, walletsDir+"/"+nm.wallet)
		}
		for _, t := range targets {
			if e.exists(t) {
				return fmt.Errorf("%s already exists: existing material is not overwritten", t)
			}
		}
		// ---- política (opcional, solo si YA es v2) ----
		var polB []byte
		if len(o.GrantAgent) > 0 {
			if polB, err = e.policyWithConnGrants(o, cf, catBytes); err != nil {
				return err
			}
		}
		// ---- escritura: secretos → wallet → catálogo → política ----
		if err = e.mkdir(credDir, 0700); err != nil {
			return err
		}
		if err = e.writeAtomic(credDir+"/"+nm.read, []byte(readPw+"\n"), 0600); err != nil {
			return err
		}
		if o.WriteUser != "" {
			if err = e.writeAtomic(credDir+"/"+nm.write, []byte(writePw+"\n"), 0600); err != nil {
				return err
			}
		}
		for _, n := range sortedKeys(pems) {
			if err = e.writeAtomic(credDir+"/"+n, pems[n], 0600); err != nil {
				return err
			}
		}
		if walletPw != "" {
			if err = e.writeAtomic(credDir+"/"+nm.walletPw, []byte(walletPw+"\n"), 0600); err != nil {
				return err
			}
		}
		if wallet != nil {
			if err = e.mkdir(walletsDir, 0700); err != nil {
				return err
			}
			if err = e.mkdir(walletsDir+"/"+nm.wallet, 0700); err != nil {
				return err
			}
			for _, n := range sortedKeys(wallet) {
				if err = e.writeAtomic(walletsDir+"/"+nm.wallet+"/"+n, wallet[n], 0600); err != nil {
					return err
				}
			}
		}
		if err = e.fp("conn-after-secrets"); err != nil {
			return err
		}
		if err = e.writeAtomic(pathConns, catBytes, 0600); err != nil {
			return err
		}
		if polB != nil {
			if err = e.writeAtomic(pathPolicy, polB, 0600); err != nil {
				return err
			}
		}
		state := "DISABLED"
		if o.Enable {
			state = "enabled"
		}
		e.step("connection %s (%s, %s/%s) added %s; credentials protected (0600)", o.Alias, id, o.Engine, o.Env, state)
		return nil
	})
}

// connElement construye el elemento JSON de una conexión nueva. enabled solo es true con --enable (y nunca en producción).
func connElement(o connAddOpts, id string, nm connNames, hasWallet, hasWalletPw bool) orderedMap {
	type cred struct {
		User   string `json:"user"`
		Secret string `json:"secret"`
	}
	type creds struct {
		Read  cred  `json:"read"`
		Write *cred `json:"write,omitempty"`
	}
	type tlsT struct {
		Mode   string `json:"mode,omitempty"`
		CA     string `json:"ca_credential,omitempty"`
		Cert   string `json:"client_cert_credential,omitempty"`
		Key    string `json:"client_key_credential,omitempty"`
		Wallet string `json:"wallet,omitempty"`
		WPass  string `json:"wallet_password_credential,omitempty"`
	}
	type pin struct {
		SysID    string `json:"system_identifier,omitempty"`
		PDB      string `json:"pdb,omitempty"`
		Instance string `json:"instance,omitempty"`
	}
	type conn struct {
		ID, Alias, Engine, Project, Environment string
		Enabled                                 bool
		Host                                    string
		Port                                    int
		Database, ServiceName, SID              string
		Credentials                             creds
		TLS                                     *tlsT
		Pin                                     *pin
		Schemas                                 []string
		Limits                                  map[string]int
	}
	c := conn{ID: id, Alias: o.Alias, Engine: o.Engine, Project: o.Project, Environment: o.Env, Enabled: o.Enable, Host: o.Host, Port: o.Port,
		Database: o.Database, ServiceName: o.ServiceName, SID: o.SID, Credentials: creds{Read: cred{o.ReadUser, nm.read}}, Schemas: o.Schemas}
	if o.WriteUser != "" {
		c.Credentials.Write = &cred{o.WriteUser, nm.write}
	}
	t := tlsT{Mode: o.TLSMode}
	if o.CAFile != "" {
		t.CA = nm.ca
	}
	if o.CertFile != "" {
		t.Cert, t.Key = nm.cert, nm.key
	}
	if hasWallet {
		t.Wallet = nm.wallet
	}
	if hasWalletPw {
		t.WPass = nm.walletPw
	}
	if t != (tlsT{}) {
		c.TLS = &t
	}
	if o.PDB != "" || o.Instance != "" || o.SysID != "" {
		c.Pin = &pin{o.SysID, o.PDB, o.Instance}
	}
	if len(o.Limits) > 0 {
		c.Limits = o.Limits
	}
	// se serializa a mano para conservar el orden de las claves y omitir las vacías
	m := orderedMap{}
	m.add("id", c.ID).add("alias", c.Alias).add("engine", c.Engine).add("project", c.Project).add("environment", c.Environment).add("enabled", c.Enabled)
	if o.Engine == connections.AWS {
		type awsT struct {
			Region        string   `json:"region"`
			AccountID     string   `json:"account_id"`
			ReadRoleARN   string   `json:"read_role_arn"`
			WriteRoleARN  string   `json:"write_role_arn,omitempty"`
			AllowedWrites []string `json:"allowed_writes,omitempty"`
			DeployRoleARN string   `json:"deploy_role_arn,omitempty"`
		}
		m.add("credentials", c.Credentials)
		if c.Limits != nil {
			m.add("limits", c.Limits)
		}
		m.add("aws", awsT{o.Region, o.AccountID, o.ReadRoleARN, o.WriteRoleARN, o.AllowedWrites, o.DeployRoleARN})
		return m
	}
	m.add("host", c.Host).add("port", c.Port)
	if c.Database != "" {
		m.add("database", c.Database)
	}
	if c.ServiceName != "" {
		m.add("service_name", c.ServiceName)
	}
	if c.SID != "" {
		m.add("sid", c.SID)
	}
	m.add("credentials", c.Credentials)
	if c.TLS != nil {
		m.add("tls", c.TLS)
	}
	if c.Pin != nil {
		m.add("identity_pin", c.Pin)
	}
	if c.Schemas != nil {
		m.add("schemas", c.Schemas)
	}
	if c.Limits != nil {
		m.add("limits", c.Limits)
	}
	if o.Engine == connections.Mail {
		m.add("mail", map[string][]string{"folders": o.Folders})
	}
	return m
}

// orderedMap serializa pares clave/valor en el orden de inserción.
type orderedMap struct {
	keys []string
	vals map[string]any
}

func (m *orderedMap) add(k string, v any) *orderedMap {
	if m.vals == nil {
		m.vals = map[string]any{}
	}
	m.keys = append(m.keys, k)
	m.vals[k] = v
	return m
}

func (m orderedMap) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range m.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		vb, err := json.Marshal(m.vals[k])
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// connGrant añade (sin duplicar) un permiso de conexión a la política v2, conservando todo lo demás.
func (p *policy) connGrant(identity, conn string, ops []string) {
	if p.ConnectionGrants == nil {
		p.ConnectionGrants = &[]polConnGrant{}
	}
	g := *p.ConnectionGrants
	for i := range g {
		if g[i].Identity == identity && g[i].Connection == conn {
			have := map[string]bool{}
			for _, o := range g[i].Operations {
				have[o] = true
			}
			for _, o := range ops {
				if !have[o] {
					g[i].Operations = append(g[i].Operations, o)
				}
			}
			*p.ConnectionGrants = g
			return
		}
	}
	*p.ConnectionGrants = append(g, polConnGrant{identity, conn, ops})
}

// policyWithConnGrants devuelve la política v2 con los permisos del agente sobre la conexión nueva. NO migra: una política v1
// se rechaza con instrucciones (la migración v1→v2 es una orden explícita aparte).
func (e *Env) policyWithConnGrants(o connAddOpts, cf *connsFile, catBytes []byte) ([]byte, error) {
	pol, err := e.loadPolicy()
	if err != nil {
		return nil, err
	}
	if pol.Version != 2 {
		return nil, fmt.Errorf("--grant-agent requires a v2 policy and the current one is v%d: it is not migrated automatically. Add the connection without --grant-agent (nobody will have operations: denied by default) and migrate the policy with the explicit command for it", pol.Version)
	}
	ops, err := grantOps(o.Engine, o.GrantAgent, o.canWrite(), o.Env)
	if err != nil {
		return nil, err
	}
	if len(ops) == 0 {
		return nil, errors.New("--grant-agent without operations")
	}
	who := o.GrantIdentity
	if who == "" {
		who = e.Names.Worker
	}
	found := false
	for _, i := range pol.Identities {
		if i.Name == who && i.Role == auth.RoleAgent {
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("the agent identity %q does not exist in the policy", who)
	}
	pol.connGrant(who, o.Alias, ops)
	for _, w := range ops {
		if auth.IsConnWriteOp(w) { // las escrituras necesitan aprobador con permiso sobre ESTA conexión
			for _, ap := range approverNames(pol) {
				pol.connGrant(ap, o.Alias, []string{auth.OpApprove})
			}
			break
		}
	}
	cat, err := e.loadCatalog()
	if err != nil {
		return nil, err
	}
	return policyBytes(pol, cat)
}

// ---------- habilitar / deshabilitar ----------

func (e *Env) connSet(alias string, enable, prodAck, apply bool) error {
	if err := e.requireAdmin(); err != nil {
		return err
	}
	if prodAck && !enable {
		return errors.New("--prod-acknowledged only applies to «enable»")
	}
	return e.mutateConfig("connection-set", apply, func() error {
		out, _, err := e.connSetDoc(alias, enable, prodAck)
		if err != nil {
			return err
		}
		e.step("connection %s: enabled=%v (the credentials are NOT removed)", alias, enable)
		return e.writeAtomic(pathConns, out, 0600)
	})
}

// connSetDoc calcula (sin escribir) el catálogo resultante de habilitar o deshabilitar una conexión y si eso cambia algo.
// Es la única lógica de enable/disable: la comparten la vía heredada por banderas y la interactiva.
func (e *Env) connSetDoc(alias string, enable, prodAck bool) (out []byte, changed bool, err error) {
	cf, err := e.loadConnsFile()
	if err != nil {
		if isNotExist(err) {
			return nil, false, errors.New("there is no connection catalog")
		}
		return nil, false, err
	}
	idx, _, err := cf.aliasIndex()
	if err != nil {
		return nil, false, err
	}
	i, ok := idx[alias]
	if !ok {
		return nil, false, fmt.Errorf("the connection %q does not exist", alias)
	}
	var m map[string]json.RawMessage
	if err = json.Unmarshal(cf.Connections[i], &m); err != nil {
		return nil, false, err
	}
	var env string
	var was bool
	_ = json.Unmarshal(m["environment"], &env)
	_ = json.Unmarshal(m["enabled"], &was)
	set := func(k string, v any) {
		b, _ := json.Marshal(v)
		m[k] = b
	}
	switch {
	case enable && env == connections.EnvProd:
		if !prodAck {
			return nil, false, errors.New("enabling a PRODUCTION connection requires --prod-acknowledged (explicit acknowledgement; it never accepts writes in v0.3.0)")
		}
		set("enabled", true)
		set("prod_acknowledged", true)
	case enable:
		if prodAck {
			return nil, false, errors.New("--prod-acknowledged is only valid on production connections")
		}
		set("enabled", true)
	default:
		set("enabled", false)
		delete(m, "prod_acknowledged") // volver a habilitar producción exigirá un nuevo reconocimiento
	}
	nb, err := marshalSorted(m, connKeyOrder)
	if err != nil {
		return nil, false, err
	}
	cf.Connections[i] = nb
	out, err = cf.bytes()
	return out, was != enable, err
}

var connKeyOrder = []string{"id", "alias", "engine", "project", "environment", "enabled", "prod_acknowledged", "host", "port", "database", "service_name", "sid", "credentials", "tls", "identity_pin", "schemas", "limits", "aws", "mail"}

// marshalSorted serializa un objeto con las claves conocidas en su orden y el resto (si lo hubiera) alfabéticamente.
func marshalSorted(m map[string]json.RawMessage, order []string) (json.RawMessage, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	first := true
	write := func(k string) {
		v, ok := m[k]
		if !ok {
			return
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(v)
	}
	seen := map[string]bool{}
	for _, k := range order {
		seen[k] = true
		write(k)
	}
	for _, k := range sortedKeys(m) {
		if !seen[k] {
			write(k)
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// ---------- consulta (sin secretos) ----------

func (e *Env) connStatus(c connections.Connection) string {
	if probs := e.connProblems(c); len(probs) > 0 {
		return "PROBLEM: " + strings.Join(probs, "; ")
	}
	return "ok"
}

func (e *Env) connList() error {
	conns, err := e.loadConns()
	if err != nil {
		if isNotExist(err) {
			e.logf("(no connection catalog)")
			return nil
		}
		return err
	}
	for _, c := range conns.Connections {
		e.logf("%-20s id=%-10s engine=%-10s project=%-14s env=%-7s enabled=%-5v write=%-5v target=%s:%d material=[%s]",
			c.Alias, c.ID, c.Engine, c.Project, c.Environment, c.Enabled, c.CanWrite(), c.Host, c.Port, e.connStatus(c))
	}
	return nil
}

func (e *Env) connShow(alias string) error {
	conns, err := e.loadConns()
	if err != nil {
		if isNotExist(err) {
			return errors.New("there is no connection catalog")
		}
		return err
	}
	var c *connections.Connection
	for i := range conns.Connections {
		if conns.Connections[i].Alias == alias {
			c = &conns.Connections[i]
		}
	}
	if c == nil {
		return fmt.Errorf("the connection %q does not exist", alias)
	}
	dest := c.Database
	if c.ServiceName != "" {
		dest = "service_name=" + c.ServiceName
	} else if c.SID != "" {
		dest = "sid=" + c.SID
	}
	e.logf("alias:        %s\nid:           %s\nengine:       %s\nproject:      %s\nenvironment:  %s\nenabled:      %v\ntarget:       %s:%d %s", c.Alias, c.ID, c.Engine, c.Project, c.Environment, c.Enabled, c.Host, c.Port, dest)
	if c.Mail != nil {
		e.logf("folders:      %s", strings.Join(c.Mail.Folders, ", "))
	}
	e.logf("tls:          mode=%s ca=%s client=%s wallet=%s", c.TLS.Mode, nonEmpty(c.TLS.CARef), nonEmpty(c.TLS.ClientCertRef), nonEmpty(c.TLS.WalletRef))
	e.logf("limits:       rows=%d bytes=%d timeout_ms=%d lock_ms=%d rows_changed=%d", c.Limits.MaxRows, c.Limits.MaxBytes, c.Limits.StatementTimeoutMs, c.Limits.LockTimeoutMs, c.Limits.MaxRowsChanged)
	e.logf("read credential:  user=%s ref=%s", c.Read.User, c.Read.Secret)
	if c.Write != nil {
		e.logf("write credential: user=%s ref=%s", c.Write.User, c.Write.Secret)
	} else {
		e.logf("write credential: (none: read only by construction)")
	}
	e.logf("material:     %s", e.connStatus(*c))
	if pb, err := e.read(pathPolicy); err == nil {
		if pol, perr := auth.Parse(pb); perr == nil {
			e.logf("policy v%d: operations on this connection:", pol.Version)
			n := 0
			for _, g := range pol.ConnGrants {
				if g.Connection == alias {
					e.logf("  %s: %s", g.Identity, strings.Join(g.Operations, ", "))
					n++
				}
			}
			if n == 0 {
				e.logf("  (none: denied by default)")
			}
		}
	}
	return nil
}

func nonEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
