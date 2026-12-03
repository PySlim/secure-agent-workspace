package ws

import (
	"archive/tar"
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// «ws image build» builds a container image from a commit of a repository in a project's workspace, on the host,
// after the developer has read the build file and said yes. The agent never gets a container runtime: it prepares
// and commits the Containerfile, and asks for the build. The context is the commit (git archive inside the
// workspace), never uncommitted files, so what is built is what can be reviewed. The archive comes from the agent's
// side, so it is unpacked with limits and confined to its folder.
//
// Builds run rootless on the host with the RUN steps' root mapped to a subordinate uid (as in every ws container),
// no secrets, no host folders and Podman's default build network: internet, but not the host's own services. The
// egress allowlist cannot apply here: rootless builds cannot join a named network. --offline builds without network.

// Limits of a build context.
const (
	MaxContextBytes   = 2 << 30 // 2 GiB
	MaxContextEntries = 200000
)

// Labels of images built by ws.
const (
	LabelImageOf     = "claude-ws.image-of" // project
	LabelImageSource = "claude-ws.source"   // repo dir@commit
)

var (
	repoDirRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	gitRefRe   = regexp.MustCompile(`^[A-Za-z0-9._/@{}~^-]{1,200}$`)
	shaRe      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	localTagRe = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?$`)
	addURLRe   = regexp.MustCompile(`(?i)^\s*ADD\s+(--\S+\s+)*\S*(https?://|git@|git://)`)
	fromRe     = regexp.MustCompile(`(?i)^\s*FROM\s+(--\S+\s+)*(\S+)`)
)

// Streamer runs the runtime with its standard output written to w (for output too large for a string).
type Streamer interface {
	Stream(w io.Writer, args ...string) error
}

// Commit is the commit a build uses.
type Commit struct {
	SHA, Summary string // Summary: «abc1234 2026-12-03 Author: subject»
	Dirty        bool   // the working tree has uncommitted changes (they are not built)
}

// ValidRepoDir checks a folder relative to /workspace.
func ValidRepoDir(d string) error {
	if !repoDirRe.MatchString(d) || slicesHasDots(d) {
		return fmt.Errorf("%q: give the repository folder relative to /workspace (e.g. acme-backend)", d)
	}
	return nil
}

func slicesHasDots(d string) bool {
	for _, p := range strings.Split(d, "/") {
		if p == "." || p == ".." {
			return true
		}
	}
	return false
}

func (x *Executor) wsGit(dir string, args ...string) (string, error) {
	return x.RT.Output(append([]string{"exec", "--user", x.wsUser(), x.wsContainer(), "git", "-C", "/workspace/" + dir}, args...)...)
}

// ResolveCommit finds the commit of ref in the repository dir of the project's (running) workspace.
func (x *Executor) ResolveCommit(dir, ref string) (*Commit, error) {
	if err := ValidRepoDir(dir); err != nil {
		return nil, err
	}
	if !gitRefRe.MatchString(ref) || strings.HasPrefix(ref, "-") {
		return nil, fmt.Errorf("%q is not a git revision", ref)
	}
	out, err := x.wsGit(dir, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	sha := strings.TrimSpace(out)
	if err != nil || !shaRe.MatchString(sha) {
		return nil, fmt.Errorf("no commit %q in /workspace/%s (is it a git repository? ws shell %s)", ref, dir, x.Project.Name)
	}
	sum, _ := x.wsGit(dir, "log", "-1", "--format=%h %ad %an: %s", "--date=short", sha)
	c := &Commit{SHA: sha, Summary: strings.TrimSpace(sum)}
	if st, err := x.wsGit(dir, "status", "--porcelain"); err == nil && strings.TrimSpace(st) != "" {
		c.Dirty = true
	}
	return c, nil
}

// ExportCommit writes the commit's files (git archive in the workspace) into the empty folder dst.
func (x *Executor) ExportCommit(dir, sha, dst string) error {
	s, ok := x.RT.(Streamer)
	if !ok {
		return errors.New("this runtime cannot stream (bug)")
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := s.Stream(pw, "exec", "--user", x.wsUser(), x.wsContainer(), "git", "-C", "/workspace/"+dir, "archive", "--format=tar", sha)
		pw.CloseWithError(err)
		done <- err
	}()
	xerr := ExtractTar(pr, dst, MaxContextBytes, MaxContextEntries)
	if xerr == nil {
		// tar ends at its end-of-archive marker, but the writer still sends the record padding after it.
		_, _ = io.Copy(io.Discard, io.LimitReader(pr, 1<<20))
	}
	pr.CloseWithError(errors.New("extraction stopped"))
	serr := <-done
	if xerr != nil {
		return fmt.Errorf("build context: %v", xerr)
	}
	if serr != nil {
		return fmt.Errorf("git archive in the workspace: %v", serr)
	}
	return nil
}

// ExtractTar unpacks a tar stream into dst without letting it write outside dst: only regular files, folders and
// symbolic links that point inside dst; no absolute or «..» paths, no devices; size and entry limits.
func ExtractTar(r io.Reader, dst string, maxBytes int64, maxEntries int) error {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer root.Close()
	tr := tar.NewReader(r)
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if n >= maxEntries {
			return fmt.Errorf("more than %d entries", maxEntries)
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if h.Typeflag == tar.TypeXGlobalHeader || name == "." {
			continue
		}
		if !filepath.IsLocal(filepath.FromSlash(name)) {
			return fmt.Errorf("%q: path outside the context", h.Name)
		}
		local := filepath.FromSlash(name)
		if d := filepath.Dir(local); d != "." {
			if err := root.MkdirAll(d, 0o755); err != nil {
				return fmt.Errorf("%s: %v", h.Name, err)
			}
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(local, 0o755); err != nil {
				return fmt.Errorf("%s: %v", h.Name, err)
			}
		case tar.TypeReg:
			total += h.Size
			if total > maxBytes {
				return fmt.Errorf("larger than %d MiB", maxBytes>>20)
			}
			mode := os.FileMode(0o644)
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := root.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return fmt.Errorf("%s: %v", h.Name, err)
			}
			_, cerr := io.Copy(f, io.LimitReader(tr, h.Size))
			if err := f.Close(); cerr == nil {
				cerr = err
			}
			if cerr != nil {
				return fmt.Errorf("%s: %v", h.Name, cerr)
			}
		case tar.TypeSymlink:
			t := filepath.FromSlash(h.Linkname)
			if filepath.IsAbs(t) || !filepath.IsLocal(filepath.Join(filepath.Dir(local), t)) {
				return fmt.Errorf("%q: symbolic link to %q leaves the context", h.Name, h.Linkname)
			}
			if err := root.Symlink(h.Linkname, local); err != nil {
				return fmt.Errorf("%s: %v", h.Name, err)
			}
		default:
			return fmt.Errorf("%q: unsupported entry type %q", h.Name, string(h.Typeflag))
		}
	}
}

// BuildFile picks the build file in the context: the one given, or Containerfile, or Dockerfile. It must be a
// regular file inside the context.
func BuildFile(ctx, given string) (string, error) {
	cands := []string{"Containerfile", "Dockerfile"}
	if given != "" {
		if !filepath.IsLocal(filepath.FromSlash(given)) {
			return "", fmt.Errorf("--file %q: a path inside the repository", given)
		}
		cands = []string{filepath.FromSlash(given)}
	}
	for _, c := range cands {
		fi, err := os.Lstat(filepath.Join(ctx, c))
		if err == nil && fi.Mode().IsRegular() {
			return c, nil
		}
		if err == nil {
			return "", fmt.Errorf("%s is not a regular file", c)
		}
	}
	if given != "" {
		return "", fmt.Errorf("%s is not in that commit", given)
	}
	return "", errors.New("no Containerfile or Dockerfile at the root of that commit (use --file PATH)")
}

// CheckBuildFile reads the build file and returns its base images. ADD from a URL or git is refused: the builder
// fetches those on the host itself, outside the build's network.
func CheckBuildFile(data []byte) (froms []string, err error) {
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for ln := 1; sc.Scan(); ln++ {
		l := sc.Text()
		if addURLRe.MatchString(l) {
			return nil, fmt.Errorf("line %d: ADD from a URL or git repository is not allowed (the host would fetch it); use RUN curl/git, or COPY", ln)
		}
		if m := fromRe.FindStringSubmatch(l); m != nil {
			froms = append(froms, m[2])
		}
	}
	return froms, sc.Err()
}

// Printable makes agent-written text safe to show in a review: control characters (terminal escape sequences that
// could hide or rewrite lines) are shown as \xNN; newlines and tabs stay.
func Printable(s string) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "\uFFFD") {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// DefaultImageTag is localhost/PROJECT-REPO:SHORTSHA.
func DefaultImageTag(project, dir, sha string) string {
	base := strings.ToLower(path.Base(dir))
	base = regexp.MustCompile(`[^a-z0-9._-]+`).ReplaceAllString(base, "-")
	base = strings.Trim(base, "._-")
	if base == "" {
		base = "app"
	}
	return "localhost/" + project + "-" + base + ":" + sha[:12]
}

// LocalImageTag checks a --tag (NAME[:TAG], local: the registry is chosen at «ws image push») and writes it as
// localhost/NAME:TAG.
func LocalImageTag(t string) (string, error) {
	t = strings.TrimPrefix(t, "localhost/")
	first, _, nested := strings.Cut(t, "/")
	if !localTagRe.MatchString(t) || (nested && strings.ContainsAny(first, ".:")) {
		return "", fmt.Errorf("--tag %q: a local name like acme-api or acme-api:1.4 (lowercase; the registry goes in «ws image push»)", t)
	}
	if !strings.Contains(path.Base(t), ":") {
		t += ":latest"
	}
	return "localhost/" + t, nil
}

// BuildArgs is «podman build» for a reviewed context: RUN steps as a subordinate uid, labels saying where the image
// comes from, and no network when offline.
func BuildArgs(project, source, sha, file, tag, ctx string, offline bool) []string {
	a := []string{"build", "--userns-uid-map", "0:1:65536", "--userns-gid-map", "0:1:65536",
		"--label", LabelImageOf + "=" + project, "--label", LabelImageSource + "=" + source,
		"--label", "org.opencontainers.image.revision=" + sha,
		"--file", filepath.Join(ctx, file), "--tag", tag}
	if offline {
		a = append(a, "--network", "none")
	}
	return append(a, ctx)
}

var pushDestRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(\.[a-z0-9-]+|:[0-9]+)+/[a-z0-9]+([._/-][a-z0-9]+)*(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?$`)

// ValidPushDest checks a destination: a full reference with its registry (REGISTRY/REPOSITORY[:TAG]).
func ValidPushDest(d string) error {
	host, _, _ := strings.Cut(d, "/")
	if !pushDestRe.MatchString(d) || (!strings.Contains(host, ".") && !strings.HasPrefix(host, "localhost:")) {
		return fmt.Errorf("%q: give the full destination, REGISTRY/REPOSITORY[:TAG] (e.g. 123456789012.dkr.ecr.us-east-1.amazonaws.com/acme-api:1.4 or ghcr.io/acme-org/acme-api:1.4)", d)
	}
	return nil
}

// DigestRef is REPOSITORY@DIGEST for a pushed destination (its tag dropped), the reference that cannot move.
func DigestRef(dest, digest string) string {
	if digest == "" {
		return dest
	}
	repo := dest
	if i := strings.LastIndex(dest, ":"); i > strings.LastIndex(dest, "/") {
		repo = dest[:i]
	}
	return repo + "@" + digest
}

// PushHint explains an authentication failure of «podman push».
func PushHint(dest string, err error) error {
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "unauthorized") && !strings.Contains(msg, "authentication required") && !strings.Contains(msg, "denied") {
		return err
	}
	host, _, _ := strings.Cut(dest, "/")
	hint := "podman login " + host
	if m := regexp.MustCompile(`^[0-9]{12}\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com$`).FindStringSubmatch(host); m != nil {
		hint = "aws ecr get-login-password --region " + m[1] + " | podman login --username AWS --password-stdin " + host
	} else if host == "ghcr.io" {
		hint = "gh auth refresh -s write:packages && gh auth token | podman login ghcr.io -u $(gh api user -q .login) --password-stdin"
	}
	return fmt.Errorf("%v\n  the registry refused the push: log in on this machine with your own credentials, then retry:\n  %s", err, hint)
}
