// Package launcher keeps hsadmin to one running instance per user and
// opens the browser on it.
//
// The running instance writes instance.json (owner-only) with its URL and a
// control secret. A second start reads the file, asks the running instance
// for a fresh one-time sign-in URL, opens the browser and exits.
package launcher

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nanosonde/hsadmin/internal/atomicfile"
)

const fileName = "instance.json"

// ControlHeader must match server.ControlHeader.
const ControlHeader = "X-HSA-Control"

// Instance describes the running instance.
type Instance struct {
	PID     int    `json:"pid"`
	URL     string `json:"url"` // e.g. http://127.0.0.1:47800
	Control string `json:"control"`
}

// Write records the running instance in dir.
func Write(dir string, in Instance) error {
	data, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, fileName), append(data, '\n'), 0o600)
}

// Read loads instance.json. It returns fs.ErrNotExist if there is none.
func Read(dir string) (Instance, error) {
	var in Instance
	data, err := os.ReadFile(filepath.Join(dir, fileName))
	if err != nil {
		return in, err
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return in, fmt.Errorf("parse %s: %w", fileName, err)
	}
	return in, nil
}

// Remove deletes instance.json if it still belongs to the given control
// secret (another instance may have replaced it).
func Remove(dir, control string) {
	if in, err := Read(dir); err == nil && in.Control == control {
		_ = os.Remove(filepath.Join(dir, fileName))
	}
}

// ErrNoInstance means no other instance answered.
var ErrNoInstance = errors.New("no running instance")

// AskRunning asks an instance recorded in dir for a one-time sign-in URL.
// It returns ErrNoInstance if there is no record or nothing answers.
func AskRunning(ctx context.Context, dir string) (string, error) {
	in, err := Read(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNoInstance
	}
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(in.URL, "http://127.") && !strings.HasPrefix(in.URL, "http://[::1]") &&
		!strings.HasPrefix(in.URL, "http://localhost:") {
		return "", fmt.Errorf("%s names a non-loopback address %q", fileName, in.URL)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, in.URL+"/__hsa/launch", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set(ControlHeader, in.Control)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", ErrNoInstance // stale file: the instance is gone
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the running instance refused the launch request (%s)", resp.Status)
	}
	var out struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return "", fmt.Errorf("unexpected answer from the running instance: %w", err)
	}
	if !strings.HasPrefix(out.URL, in.URL+"/") {
		return "", fmt.Errorf("the running instance answered with an unexpected URL")
	}
	return out.URL, nil
}

// OpenBrowser opens url in the user's default browser.
func OpenBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// Fatal prints err and exits. On Windows the console window of a
// double-clicked program would close at once, so it waits for Enter first.
func Fatal(err error) {
	fmt.Fprintf(os.Stderr, "hsadmin: %v\n", err)
	if runtime.GOOS == "windows" {
		fmt.Fprintln(os.Stderr, "Press Enter to close this window.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(1)
}
