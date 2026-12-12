package ws

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Image roles, in the order «ws build all» and «ws pull» handle them.
var ImageRoles = []string{"egress", "executor", "workspace", "runner"}

// RoleImage is the local name of a role's image (what start, project and tf run).
func (c *Config) RoleImage(role string) string {
	switch role {
	case "workspace":
		return c.Image
	case "executor":
		return c.ExecutorImage()
	case "egress":
		return c.EgressImage()
	case "runner":
		return c.RunnerImage()
	}
	return ""
}

// rolesFor expands «all» to the roles this configuration uses (no executor image without the container executor).
func rolesFor(c *Config, what string) ([]string, error) {
	if what == "" || what == "all" {
		var rs []string
		for _, r := range ImageRoles {
			if r != "executor" || c.Executor == ExecutorContainer {
				rs = append(rs, r)
			}
		}
		return rs, nil
	}
	if c.RoleImage(what) == "" {
		return nil, fmt.Errorf("unknown image %q (all, %s)", what, strings.Join(ImageRoles, ", "))
	}
	return []string{what}, nil
}

// Git runs git; tests replace it.
type Git interface {
	Output(dir string, args ...string) (string, error)
	// Archive writes «git archive --format=tar REF» of the repository in dir to w.
	Archive(dir, ref string, w io.Writer) error
}

// GitCLI is the git found in PATH.
var GitCLI Git = gitCLI{}

type gitCLI struct{}

func (gitCLI) Output(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", fmt.Errorf("git %s: %s", args[0], firstLine(string(ee.Stderr)))
		}
		return "", fmt.Errorf("git not available: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func (gitCLI) Archive(dir, ref string, w io.Writer) error {
	cmd := exec.Command("git", "-C", dir, "archive", "--format=tar", ref)
	var errb strings.Builder
	cmd.Stdout, cmd.Stderr = w, &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git archive %s: %s", ref, firstLine(errb.String()))
	}
	return nil
}

// Source is the clone of this repository the images are built from: the Containerfiles in workspace/images, the
// skills in skill/ and, for the executor, the Go code at Ref (git archive: committed code only).
type Source struct {
	Dir     string
	Ref     string
	cleanup func()
}

// Close removes a temporary clone.
func (s *Source) Close() {
	if s.cleanup != nil {
		s.cleanup()
	}
}

func isSourceDir(dir string) bool {
	fi, err := os.Stat(filepath.Join(dir, "workspace", "images", "executor", "Containerfile"))
	return err == nil && fi.Mode().IsRegular()
}

// FindSource locates the clone to build from: src (a directory or a git URL, from --src or WS_SECEX_SRC), else the
// current directory when it is a clone. A URL is cloned into a temporary directory (Close removes it).
func FindSource(g Git, src, ref, cwd string) (*Source, error) {
	if ref == "" {
		ref = "HEAD"
	}
	if src == "" {
		if cwd != "" {
			if top, err := g.Output(cwd, "rev-parse", "--show-toplevel"); err == nil && isSourceDir(top) {
				return &Source{Dir: top, Ref: ref}, nil
			}
		}
		return nil, errors.New("«ws build» builds the images from a clone of secure-executor: run it inside the clone, " +
			"or pass --src DIR|URL (WS_SECEX_SRC); a normal install downloads them with «ws pull»")
	}
	if fi, err := os.Stat(src); err == nil && fi.IsDir() {
		abs, err := filepath.Abs(src)
		if err != nil {
			return nil, err
		}
		if !isSourceDir(abs) {
			return nil, fmt.Errorf("%s is not a clone of secure-executor (no workspace/images)", abs)
		}
		if _, err := g.Output(abs, "rev-parse", "--git-dir"); err != nil {
			return nil, fmt.Errorf("%s is not a git repository: %v", abs, err)
		}
		return &Source{Dir: abs, Ref: ref}, nil
	}
	if !strings.Contains(src, "://") && !strings.HasPrefix(src, "git@") {
		return nil, fmt.Errorf("source %q is neither a directory nor a git URL", src)
	}
	tmp, err := os.MkdirTemp("", "ws-src-")
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(tmp, "repo")
	cmd := exec.Command("git", "clone", "--quiet", src, dir)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		os.RemoveAll(tmp)
		return nil, fmt.Errorf("git clone %s: %v", src, err)
	}
	if _, err := g.Output(dir, "checkout", "--quiet", ref); err != nil {
		os.RemoveAll(tmp)
		return nil, err
	}
	return &Source{Dir: dir, Ref: "HEAD", cleanup: func() { os.RemoveAll(tmp) }}, nil
}

// Builder builds the images with podman from a Source.
type Builder struct {
	X   *Executor
	Src *Source
	Git Git
	// Platforms («linux/amd64,linux/arm64»): build every role for each and keep it as a manifest list under the
	// role's name (what a release pushes). Empty: one image for this machine's architecture.
	Platforms string
}

var platformsRe = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9]+(/v[0-9]+)?(,[a-z0-9]+/[a-z0-9]+(/v[0-9]+)?)*$`)

// ValidPlatforms checks a --platform list (os/arch[/variant], comma-separated).
func ValidPlatforms(p string) error {
	if !platformsRe.MatchString(p) {
		return fmt.Errorf("--platform %q: give os/arch pairs separated by commas (e.g. linux/amd64,linux/arm64)", p)
	}
	return nil
}

// NewBuilder uses the real git.
func NewBuilder(x *Executor, src *Source) *Builder { return &Builder{X: x, Src: src, Git: GitCLI} }

func (b *Builder) images(role string) string {
	return filepath.Join(b.Src.Dir, "workspace", "images", role)
}

// podmanBuild builds the image name: a plain image, or with Platforms a manifest list with one image per platform.
func (b *Builder) podmanBuild(name string, args ...string) error {
	a := []string{"build", "--label", "claude-ws.image=" + b.X.Cfg.Name}
	if b.Platforms == "" {
		a = append(a, "-t", name)
	} else {
		// «--manifest» adds to an existing list: start from none, or a rebuild would keep the old images in it.
		// A plain image of that name only loses the name (untag), so a container still using it is not touched.
		if _, err := b.X.RT.Output("manifest", "exists", name); err == nil {
			if _, err := b.X.RT.Output("manifest", "rm", name); err != nil {
				return err
			}
		} else if _, err := b.X.RT.Output("image", "exists", name); err == nil {
			if _, err := b.X.RT.Output("untag", name); err != nil {
				return err
			}
		}
		a = append(a, "--platform", b.Platforms, "--manifest", name)
	}
	return b.X.RT.Interactive(append(a, args...)...)
}

// Build builds «all» or one role. Claude Code is not in the workspace image: EnsureClaude installs it per project.
func (b *Builder) Build(what string) error {
	roles, err := rolesFor(b.X.Cfg, what)
	if err != nil {
		return err
	}
	for _, r := range roles {
		fmt.Fprintf(b.X.Out, "== build %s → %s\n", r, b.X.Cfg.RoleImage(r))
		if err := b.build(r); err != nil {
			return fmt.Errorf("build %s: %w", r, err)
		}
	}
	if b.Platforms == "" {
		// The images of a manifest list have no name of their own: pruning could take them, so not after --platform.
		b.X.PruneImages()
	}
	return nil
}

func (b *Builder) build(role string) error {
	c := b.X.Cfg
	switch role {
	case "workspace":
		return b.podmanBuild(c.Image, "--build-context", "skills="+filepath.Join(b.Src.Dir, "skill"), b.images("workspace"))
	case "executor":
		return b.buildExecutor()
	}
	return b.podmanBuild(c.RoleImage(role), b.images(role))
}

// buildExecutor copies the executor's context and the committed code at Src.Ref (never uncommitted changes) into a
// temporary directory and builds it there.
func (b *Builder) buildExecutor() error {
	ctx, err := os.MkdirTemp("", "ws-executor-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(ctx)
	if err := copyDir(b.images("executor"), ctx); err != nil {
		return err
	}
	if err := b.archive(filepath.Join(ctx, "src")); err != nil {
		return err
	}
	ver, err := b.Git.Output(b.Src.Dir, "describe", "--tags", "--always", b.Src.Ref)
	if err != nil {
		if ver, err = b.Git.Output(b.Src.Dir, "rev-parse", "--short", b.Src.Ref); err != nil {
			return err
		}
	}
	fmt.Fprintf(b.X.Out, "secure-executor: %s @ %s (%s)\n", b.Src.Dir, b.Src.Ref, ver)
	return b.podmanBuild(b.X.Cfg.ExecutorImage(), "--build-arg", "VERSION="+ver,
		"--build-arg", "WS_IMAGE_LABEL="+b.X.Cfg.Name, ctx) // the build stage's label (see its Containerfile)
}

func (b *Builder) archive(dest string) error {
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := extractTar(pr, dest)
		if err == nil {
			_, err = io.Copy(io.Discard, pr) // git pads the archive past its end marker
		}
		pr.CloseWithError(err)
		done <- err
	}()
	err := b.Git.Archive(b.Src.Dir, b.Src.Ref, pw)
	pw.CloseWithError(err)
	if xerr := <-done; xerr != nil {
		return xerr // the cause: git only saw its output closed
	}
	return err
}

// extractTar unpacks a git archive into dest, refusing entries that would land outside it.
func extractTar(r io.Reader, dest string) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return fmt.Errorf("archive entry %q escapes the destination", h.Name)
		}
		p := filepath.Join(dest, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fs.FileMode(h.Mode)&0o755|0o644)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, tr)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(h.Linkname, p); err != nil {
				return err
			}
		case tar.TypeXGlobalHeader: // git's commit id
		default:
			return fmt.Errorf("archive entry %q: unsupported type %c", h.Name, h.Typeflag)
		}
	}
}

// copyDir copies a build context (regular files and directories, keeping the executable bit).
func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		t := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(t, 0o755)
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s: only regular files are copied into a build context", p)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(t, data, fi.Mode().Perm()|0o644)
	})
}

// ReleaseName is the WS_NAME install/release-ws.sh builds the release images with (their claude-ws.image label).
const ReleaseName = "claude-ws-release"

// releaseImages is set when a release is built (-ldflags "-X example.com/secure-executor/internal/ws.releaseImages=…"):
// «role=registry/name@sha256:…» pairs separated by commas. Empty in development builds.
var releaseImages string

// ReleaseImages returns the images this build of ws was released with, pinned by digest.
func ReleaseImages() (map[string]string, error) {
	if releaseImages == "" {
		return nil, errors.New("this is a development build of ws, without release images: build them with «ws build» " +
			"inside a clone of secure-executor")
	}
	m := map[string]string{}
	for _, kv := range strings.Split(releaseImages, ",") {
		role, ref, ok := strings.Cut(kv, "=")
		if !ok || !strings.Contains(ref, "@sha256:") || len(ref[strings.Index(ref, "@sha256:")+8:]) != 64 {
			return nil, fmt.Errorf("release image %q is not pinned by digest (role=name@sha256:…)", kv)
		}
		m[role] = ref
	}
	return m, nil
}

// Pull downloads the release images (by digest, so podman refuses any other content) and tags them with the local
// names the other commands use.
func (x *Executor) Pull(what string) error {
	rel, err := ReleaseImages()
	if err != nil {
		return err
	}
	roles, err := rolesFor(x.Cfg, what)
	if err != nil {
		return err
	}
	for _, r := range roles {
		ref, ok := rel[r]
		if !ok {
			return fmt.Errorf("this release has no %s image", r)
		}
		fmt.Fprintf(x.Out, "== pull %s → %s\n", ref, x.Cfg.RoleImage(r))
		if err := x.RT.Interactive("pull", ref); err != nil {
			reg, _, _ := strings.Cut(ref, "/")
			return fmt.Errorf("pull %s: %w\n  if Podman said «unauthorized», the images are private and this machine is not logged in to %s:\n"+
				"  gh auth token | podman login %s -u GITHUB_USER --password-stdin   (token with read:packages)", r, err, reg, reg)
		}
		if _, err := x.RT.Output("tag", ref, x.Cfg.RoleImage(r)); err != nil {
			return err
		}
	}
	// the images the new ones replace carry the release label, not this WS_NAME: prune both
	_, _ = x.RT.Output("image", "prune", "-f", "--filter", "label=claude-ws.image="+ReleaseName) // best effort
	x.PruneImages()
	return nil
}
