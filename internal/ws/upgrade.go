package ws

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// «ws upgrade» replaces this binary with the one of a newer release and then runs the NEW binary with
// «upgrade --apply», which fetches that release's images and recreates the containers. The second half runs in the
// version being installed on purpose: it knows its own images and how its containers are created. The contract
// between versions is only that flag.

// releaseRepo is the GitHub repository releases come from, set when a release is built
// (-ldflags "-X example.com/secure-executor/internal/ws.releaseRepo=OWNER/REPO"). Empty in development builds.
var releaseRepo string

// ReleaseRepo returns the repository this build was released from ("" for a development build).
func ReleaseRepo() string { return releaseRepo }

// ErrDevBuild: a development build is updated from its clone, not from releases.
var ErrDevBuild = errors.New("this is a development build of ws (built from a clone): update it there " +
	"(git pull; go build -o ~/.local/bin/ws ./cmd/ws; ws build all; ws recreate)")

// Version is a release version: MAJOR.MINOR.PATCH with an optional -alphaN, -betaN or -rcN.
type Version struct {
	Major, Minor, Patch int
	Pre                 string // "", "alpha", "beta" or "rc"
	PreN                int
	Text                string
}

var versionRe = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-(alpha|beta|rc)([0-9]+))?$`)

// ParseVersion reads a release version or tag (a leading «v» is accepted).
func ParseVersion(s string) (Version, bool) {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Version{}, false
	}
	n := func(i int) int { v, _ := strconv.Atoi(m[i]); return v }
	v := Version{Major: n(1), Minor: n(2), Patch: n(3), Pre: m[4], Text: strings.TrimPrefix(strings.TrimSpace(s), "v")}
	if v.Pre != "" {
		v.PreN = n(5)
	}
	return v, true
}

// Less orders versions; a prerelease comes before its final version (0.4.0-rc3 < 0.4.0).
func (v Version) Less(o Version) bool {
	rank := map[string]int{"alpha": 0, "beta": 1, "rc": 2, "": 3}
	a := [5]int{v.Major, v.Minor, v.Patch, rank[v.Pre], v.PreN}
	b := [5]int{o.Major, o.Minor, o.Patch, rank[o.Pre], o.PreN}
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// Release is one GitHub release.
type Release struct {
	Tag        string `json:"tag_name"`
	Prerelease bool   `json:"prerelease"`
	Draft      bool   `json:"draft"`
}

// NewestRelease picks the newest release above current. Prereleases count only when current is one (someone testing
// release candidates keeps getting them; a stable install only moves to stable releases).
func NewestRelease(rels []Release, current Version) (Version, bool) {
	best, found := current, false
	for _, r := range rels {
		v, ok := ParseVersion(r.Tag)
		if !ok || r.Draft || (r.Prerelease || v.Pre != "") && current.Pre == "" {
			continue
		}
		if best.Less(v) {
			best, found = v, true
		}
	}
	return best, found
}

// ReleaseSource reads releases and downloads their assets.
type ReleaseSource interface {
	Releases() ([]Release, error)
	// Download saves the named assets of tag into dir.
	Download(tag string, names []string, dir string) error
}

// GhSource uses the gh CLI with its login: it also reaches private repositories.
type GhSource struct {
	Repo string
	Gh   Runtime // Podman{Bin: "gh"}
}

func (s GhSource) Releases() ([]Release, error) {
	out, err := s.Gh.Output("api", "repos/"+s.Repo+"/releases?per_page=50")
	if err != nil {
		return nil, fmt.Errorf("gh api: %v (is «gh auth login» done, with access to %s?)", err, s.Repo)
	}
	var rels []Release
	if err := json.Unmarshal([]byte(out), &rels); err != nil {
		return nil, fmt.Errorf("gh api: unexpected answer: %v", err)
	}
	return rels, nil
}

func (s GhSource) Download(tag string, names []string, dir string) error {
	args := []string{"release", "download", tag, "-R", s.Repo, "-D", dir, "--clobber"}
	for _, n := range names {
		args = append(args, "-p", n)
	}
	if _, err := s.Gh.Output(args...); err != nil {
		return fmt.Errorf("gh release download %s: %v", tag, err)
	}
	return nil
}

// HTTPSource uses plain HTTPS: public repositories only.
type HTTPSource struct {
	Repo   string
	Client *http.Client
	API    string // https://api.github.com (tests change it)
	Web    string // https://github.com
}

func (s HTTPSource) get(url string) (io.ReadCloser, error) {
	resp, err := s.Client.Get(url)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("%s: not found (a private repository needs gh: install it and run «gh auth login»)", url)
		}
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

func (s HTTPSource) Releases() ([]Release, error) {
	body, err := s.get(s.API + "/repos/" + s.Repo + "/releases?per_page=50")
	if err != nil {
		return nil, err
	}
	defer body.Close()
	var rels []Release
	if err := json.NewDecoder(body).Decode(&rels); err != nil {
		return nil, fmt.Errorf("releases of %s: %v", s.Repo, err)
	}
	return rels, nil
}

func (s HTTPSource) Download(tag string, names []string, dir string) error {
	for _, n := range names {
		body, err := s.get(s.Web + "/" + s.Repo + "/releases/download/" + tag + "/" + n)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(dir, n), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err == nil {
			_, err = io.Copy(f, body)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		body.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// DefaultReleaseSource prefers gh (logged in, it reaches private repositories) and falls back to HTTPS.
func DefaultReleaseSource(repo string, lookPath func(string) (string, error)) ReleaseSource {
	if _, err := lookPath("gh"); err == nil {
		return GhSource{Repo: repo, Gh: Podman{Bin: "gh"}}
	}
	return HTTPSource{Repo: repo, Client: &http.Client{Timeout: 5 * time.Minute}, API: "https://api.github.com", Web: "https://github.com"}
}

// BinaryAsset is the release asset of this platform's ws binary.
func BinaryAsset(goos, goarch string) string {
	n := "ws-" + goos + "-" + goarch
	if goos == "windows" {
		n += ".exe"
	}
	return n
}

// checkSHA256 verifies file against its line in a SHA256SUMS file.
func checkSHA256(sums []byte, name, file string) error {
	want := ""
	sc := bufio.NewScanner(strings.NewReader(string(sums)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			want = strings.ToLower(f[0])
		}
	}
	if len(want) != 64 {
		return fmt.Errorf("SHA256SUMS has no entry for %s", name)
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s: checksum mismatch (got %s, SHA256SUMS says %s): download it again", name, got, want)
	}
	return nil
}

// Upgrade is the download-and-replace half of «ws upgrade».
type Upgrade struct {
	Src     ReleaseSource
	Current Version
	Target  string // the release to install ("" = the newest above Current)
	Exe     string // path of the running binary
	GOOS    string
	GOARCH  string
	Out     io.Writer
	// RunVersion runs «BIN version» (the downloaded binary must report the version it was released as).
	RunVersion func(bin string) (string, error)
}

// Find returns the release to install, or found=false when Current is the newest.
func (u *Upgrade) Find() (Version, bool, error) {
	if u.Target != "" {
		v, ok := ParseVersion(u.Target)
		if !ok {
			return Version{}, false, fmt.Errorf("%q is not a version (e.g. 0.4.0-rc3)", u.Target)
		}
		return v, true, nil
	}
	rels, err := u.Src.Releases()
	if err != nil {
		return Version{}, false, err
	}
	v, found := NewestRelease(rels, u.Current)
	return v, found, nil
}

// Install downloads the binary of v, checks it and puts it in place of Exe. The previous binary stays next to it as
// «Exe.previous» (to go back: move it over Exe). It returns the path of the new binary (= Exe).
func (u *Upgrade) Install(v Version) (string, error) {
	dir := filepath.Dir(u.Exe)
	tmp, err := os.MkdirTemp(dir, ".ws-upgrade-")
	if err != nil {
		return "", fmt.Errorf("cannot write in %s, where ws is installed: %v (reinstall it with install.sh where you can write, e.g. ~/.local/bin)", dir, err)
	}
	defer os.RemoveAll(tmp)
	asset := BinaryAsset(u.GOOS, u.GOARCH)
	tag := "v" + v.Text
	fmt.Fprintf(u.Out, "== download %s and SHA256SUMS of %s\n", asset, tag)
	if err := u.Src.Download(tag, []string{asset, "SHA256SUMS"}, tmp); err != nil {
		return "", err
	}
	sums, err := os.ReadFile(filepath.Join(tmp, "SHA256SUMS"))
	if err != nil {
		return "", err
	}
	bin := filepath.Join(tmp, asset)
	if err := checkSHA256(sums, asset, bin); err != nil {
		return "", err
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		return "", err
	}
	out, err := u.RunVersion(bin)
	if err != nil {
		return "", fmt.Errorf("the downloaded binary does not run: %v", err)
	}
	if f := strings.Fields(out); len(f) < 2 || f[0] != "ws" || f[1] != v.Text {
		return "", fmt.Errorf("the downloaded binary reports %q, not ws %s", strings.TrimSpace(out), v.Text)
	}
	fmt.Fprintln(u.Out, "✓ checksum and version checked")

	prev := u.Exe + ".previous"
	_ = os.Remove(prev)
	// A running binary cannot be overwritten on Windows, but it can be renamed; elsewhere the rename keeps it too.
	if err := os.Rename(u.Exe, prev); err != nil {
		return "", fmt.Errorf("cannot move the current binary aside: %v", err)
	}
	if err := os.Rename(bin, u.Exe); err != nil {
		_ = os.Rename(prev, u.Exe)
		return "", fmt.Errorf("cannot install the new binary: %v", err)
	}
	fmt.Fprintf(u.Out, "✓ %s is now ws %s (the previous one is %s)\n", u.Exe, v.Text, filepath.Base(prev))
	return u.Exe, nil
}

// CurrentPlatform is GOOS/GOARCH of this binary.
func CurrentPlatform() (string, string) { return runtime.GOOS, runtime.GOARCH }

// ApplyPlan is what «upgrade --apply» does with the containers once the images are pulled.
type ApplyPlan struct {
	SharedRunning bool      // the executor or the proxy were running: recreate them now
	Running       []Project // workspaces in use: recreating them cuts their Claude sessions
	Stopped       []Project // existing but stopped: removed, «ws claude» creates them again
}

// PlanApply looks at the containers to tell what the upgrade has to recreate.
func (x *Executor) PlanApply(ps *Projects) ApplyPlan {
	var a ApplyPlan
	for _, n := range []string{x.Cfg.ExecutorContainer(), x.Cfg.EgressContainer()} {
		if ContainerState(x.RT, n) == "running" {
			a.SharedRunning = true
		}
	}
	for _, p := range ps.List {
		switch ContainerState(x.RT, p.Container(x.Cfg)) {
		case "absent":
		case "running":
			a.Running = append(a.Running, p)
		default:
			a.Stopped = append(a.Stopped, p)
		}
	}
	return a
}

// RecreateShared replaces the executor and the proxy with containers of the current images (their state lives in
// volumes). They are started again only if start is true.
func (x *Executor) RecreateShared(start bool) error {
	for _, n := range []string{x.Cfg.EgressContainer(), x.Cfg.ExecutorContainer()} {
		if ContainerState(x.RT, n) != "absent" {
			if _, err := x.RT.Output("rm", "-f", "-t", "5", n); err != nil {
				return err
			}
		}
	}
	if !start {
		return nil
	}
	return x.StartShared()
}

// RemoveWorkspace removes a project's workspace container (volumes kept); «ws claude» creates it again.
func (x *Executor) RemoveWorkspace(p *Project) error {
	if ContainerState(x.RT, p.Container(x.Cfg)) == "absent" {
		return nil
	}
	_, err := x.RT.Output("rm", "-f", "-t", "2", p.Container(x.Cfg))
	return err
}
