// Command hkr-connector lets HKr test a network from the inside. It is
// enrolled once with a token from HKr, then runs: one outbound connection to
// HKr on 443, a toolbox container fenced to the boundary it reports, and
// nothing else. See README.md and docs/security.md.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/chrom-ar/hkr-connector/internal/bundled"
	"github.com/chrom-ar/hkr-connector/internal/identity"
	"github.com/chrom-ar/hkr-connector/internal/imagecache"
	"github.com/chrom-ar/hkr-connector/internal/runtime"
	"github.com/chrom-ar/hkr-connector/internal/tunnel"
)

// Version is set at build time.
var Version = "dev"

const defaultStateDir = "/var/lib/hkr-connector"

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = enroll(os.Args[2:])
	case "run":
		err = runCmd(os.Args[2:])
	case "status":
		err = status(os.Args[2:])
	case "toolbox-init":
		err = bundled.RunInit(os.Args[2:])
	case "version", "--version":
		fmt.Println(Version)
	default:
		usage()
	}
	if code, message := exitCode(err); code != 0 || message != "" {
		fmt.Fprintln(os.Stderr, message)
		os.Exit(code)
	}
}

// exitCode is how the connector ends after err: 3 and 4 tell systemd not
// to start it again; a stop it was asked for (SIGTERM) is a clean exit.
func exitCode(err error) (int, string) {
	switch {
	case err == nil, errors.Is(err, context.Canceled):
		return 0, ""
	case errors.Is(err, tunnel.ErrRevoked):
		return 3, "connector revoked in HKr; enroll again to use this machine"
	case errors.Is(err, tunnel.ErrSuperseded):
		return 4, "another connector took over this network"
	}
	return 1, "hkr-connector: " + err.Error()
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  hkr-connector enroll --url https://app.hkr.chrom.ar   (asks for the token)
  hkr-connector run
  hkr-connector status
  hkr-connector version`)
	os.Exit(2)
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("run it as root: it creates the toolbox's network and fences it")
	}
	return nil
}

func enroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	url := fs.String("url", "", "HKr's address")
	token := fs.String("token", "", "the one-time token HKr showed; better left out, to be asked for or read from stdin, where no other user can see it")
	dir := fs.String("state-dir", defaultStateDir, "where the identity is kept")
	named := fs.String("hkr-key-sha256", "", "trust this HKr key too, by its SHA-256: for an HKr other than the one this release knows")
	noStart := fs.Bool("no-start", false, "enroll only; start it later")
	_ = fs.Parse(args)
	if *url == "" {
		return errors.New("--url is required")
	}
	if *token == "" {
		t, err := tokenFrom(os.Stdin, os.Stdin)
		if err != nil {
			return err
		}
		*token = t
	}
	if *named != "" && !isSHA256(*named) {
		return errors.New("--hkr-key-sha256 takes the key's SHA-256, 64 hex digits, as HKr shows it")
	}
	if err := requireRoot(); err != nil {
		return err
	}
	host, _ := os.Hostname()
	req := identity.Request{URL: *url, Token: *token, Hostname: host, Version: Version,
		Trust: identity.Trust{Keys: identity.HKrKeys(), Named: *named}}
	state, err := identity.Enroll(context.Background(), req, *dir, httpClient())
	if err != nil {
		return err
	}
	fmt.Printf("Enrolled as %s for %s (%s).\n",
		plain(state.ConnectorID), plain(state.Engagement.Name), plain(state.Engagement.RootDomain))
	if *noStart {
		fmt.Println("Start it with: sudo systemctl enable --now hkr-connector, or sudo hkr-connector run")
		return nil
	}
	fmt.Println(hostService().start(*dir))
	return nil
}

// tokenFrom reads the enrollment token: asked for, unechoed, when tty is a
// terminal, or else the first line of in.
func tokenFrom(in io.Reader, tty *os.File) (string, error) {
	var line string
	if tty != nil && term.IsTerminal(int(tty.Fd())) {
		fmt.Fprint(os.Stderr, "Enrollment token: ")
		raw, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		line = string(raw)
	} else {
		read, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		line = read
	}
	if t := strings.TrimSpace(line); t != "" {
		return t, nil
	}
	return "", errors.New("no enrollment token: paste the one HKr showed, or pipe it in")
}

func status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dir := fs.String("state-dir", defaultStateDir, "where the identity is kept")
	_ = fs.Parse(args)
	state, _, err := identity.Load(*dir)
	if err != nil {
		return err
	}
	fmt.Print(statusText(state))
	return nil
}

// statusText is what `status` prints: the HKr key first, then names HKr
// sent, with nothing in them that could write to the terminal.
func statusText(state identity.State) string {
	trust := "built into this release"
	if state.HKrKeyNamed {
		trust = "named at enrollment"
	}
	return fmt.Sprintf("HKr key   %s (%s)\nconnector %s\nnetwork   %s (%s)\nsocket    %s\n",
		identity.Fingerprint(state.ServerPublicKey), trust, plain(state.ConnectorID),
		plain(state.Engagement.Name), plain(state.Engagement.RootDomain), plain(state.SocketURL))
}

// plain drops control characters: line breaks and terminal escapes.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func isSHA256(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

func runCmd(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dir := fs.String("state-dir", defaultStateDir, "where the identity is kept")
	cacheGB := fs.Int64("image-cache-gb", imagecache.DefaultLimit>>30, "how much of the toolbox image to keep, in GiB")
	repository := fs.String("image-repository", defaultImageRepository, "HKr's toolbox image repository, the only one loaded or started")
	memoryGB := fs.Int64("toolbox-memory-gb", 0, "the most memory the toolbox may use, in GiB (default: 75% of this machine's)")
	pids := fs.Int64("toolbox-pids", 4096, "the most processes the toolbox may run")
	diskGB := fs.Int64("toolbox-disk-gb", 20, "the most the toolbox may write to disk, in GiB; past it the toolbox is stopped")
	var interfaces []string
	fs.Func("interface", "test only the networks on this interface (repeatable; default: every private network)", func(name string) error {
		interfaces = append(interfaces, name)
		return nil
	})
	_ = fs.Parse(args)
	if err := requireRoot(); err != nil {
		return err
	}
	if *cacheGB < 1 {
		return errors.New("--image-cache-gb must be at least 1")
	}
	if *memoryGB < 0 || *pids < 1 || *diskGB < 1 {
		return errors.New("--toolbox-memory-gb, --toolbox-pids and --toolbox-disk-gb must be positive")
	}
	state, key, err := identity.Load(*dir)
	if err != nil {
		return err
	}
	if err := state.Trusted(identity.HKrKeys()); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	opts := runOptions{
		stateDir: *dir, imageCache: *cacheGB << 30, interfaces: interfaces, repository: *repository,
		limits: runtime.Limits{Memory: *memoryGB << 30, Pids: *pids}, diskLimit: *diskGB << 30,
	}
	return run(ctx, opts, state, key)
}

// defaultImageRepository is HKr production's toolbox image.
const defaultImageRepository = "539247475729.dkr.ecr.sa-east-1.amazonaws.com/hkr-runner"

// runOptions are the run command's flags.
type runOptions struct {
	stateDir   string
	imageCache int64
	interfaces []string // the only ones to test; empty for all
	repository string   // HKr's toolbox image repository
	limits     runtime.Limits
	diskLimit  int64 // bytes the toolbox may write
}

// httpClient honours HTTPS_PROXY, for corporate egress, and follows no
// redirect: nothing HKr serves the connector needs one.
func httpClient() *http.Client {
	return &http.Client{
		Timeout:       60 * time.Second,
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
