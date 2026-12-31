package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proofgate/internal/model"
)

// These tests run only when PROOFGATE_LIVE_IMAGE names a locally available,
// digest-pinned image (for example alpine@sha256:...). The normal unit suite
// skips them; the GitHub Actions "Docker live checks" job supplies the image.
// The image must provide /bin/sh and busybox wget (alpine qualifies).
//
// Run packages serially when invoking them (-p 1): the cleanup assertions look
// for containers labelled proofgate.managed=true, so parallel packages could
// observe each other's legitimate in-flight containers.

func TestLiveDockerRunner(t *testing.T) {
	image := os.Getenv("PROOFGATE_LIVE_IMAGE")
	if image == "" {
		t.Skip("PROOFGATE_LIVE_IMAGE is not set; live Docker tests are opt-in")
	}
	runner := NewDocker(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	info, err := runner.Check(ctx)
	if err != nil {
		t.Fatalf("Docker is required for live tests but Check failed: %v", err)
	}
	t.Logf("Docker server %s (%s/%s)", info.Version, info.OS, info.Arch)

	// Never leave containers behind even if an assertion fails.
	t.Cleanup(func() {
		out, err := exec.Command("docker", "ps", "-a", "--filter", "label=proofgate.managed=true", "--format", "{{.Names}}").Output()
		if err != nil {
			return
		}
		for _, name := range strings.Fields(string(out)) {
			_ = exec.Command("docker", "rm", "-f", name).Run()
		}
	})

	snapshot := liveSnapshot(t)
	spec := Spec{
		ImageRef:      image,
		WorkingDir:    "/workspace",
		SnapshotDir:   snapshot,
		Limits:        model.Limits{TimeoutSeconds: 20, MemoryMB: 128, CPUMillis: 500},
		PidsLimit:     64,
		TmpfsMB:       32,
		LogLimitBytes: 128 << 10,
	}

	t.Run("exit code and log capture", func(t *testing.T) {
		s := spec
		s.Command = []string{"sh", "-c", "printf 'hello-live\\n'; exit 7"}
		res, err := runner.Run(ctx, s)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.ExitCode != 7 || res.TimedOut || res.LogTruncated {
			t.Fatalf("result = %+v log=%q", res, res.Log)
		}
		if !strings.Contains(string(res.Log), "hello-live") {
			t.Fatalf("log = %q, want hello-live", res.Log)
		}
		liveWaitForNoContainers(t)
	})

	t.Run("non-root, read-only root and workspace, writable tmp", func(t *testing.T) {
		// Make one snapshot directory world-writable so the check would succeed
		// if the bind mount were accidentally writable. The read-only mount
		// must still prevent the write.
		writable := filepath.Join(snapshot, "writable")
		if err := os.Mkdir(writable, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(writable, 0o777); err != nil {
			t.Fatal(err)
		}
		script := `set -e
[ "$(id -u)" = "65534" ] || { echo BAD_UID; exit 42; }
[ "$(id -g)" = "65534" ] || { echo BAD_GID; exit 42; }
[ "$(cat /workspace/probe.txt)" = "snapshot-ok" ] || { echo BAD_SNAPSHOT; exit 42; }
if touch /workspace/writable/should-not-write 2>/dev/null; then echo WORKSPACE_WRITABLE; exit 42; fi
if touch /rootfs-should-not-write 2>/dev/null; then echo ROOTFS_WRITABLE; exit 42; fi
rootopts=$(awk '$2 == "/" { print $4 }' /proc/mounts)
case ",$rootopts," in *,ro,*) : ;; *) echo ROOT_NOT_READONLY; exit 42 ;; esac
touch /tmp/proofgate-live-write && echo TMP_OK
echo ISOLATION_OK
`
		s := spec
		s.Command = []string{"sh", "-c", script}
		res, err := runner.Run(ctx, s)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		logText := string(res.Log)
		if res.ExitCode != 0 || !strings.Contains(logText, "ISOLATION_OK") || !strings.Contains(logText, "TMP_OK") {
			t.Fatalf("isolation run exit=%d log:\n%s", res.ExitCode, logText)
		}
		for _, bad := range []string{"BAD_UID", "BAD_GID", "BAD_SNAPSHOT", "WORKSPACE_WRITABLE", "ROOTFS_WRITABLE", "ROOT_NOT_READONLY"} {
			if strings.Contains(logText, bad) {
				t.Fatalf("isolation failure marker %q in log:\n%s", bad, logText)
			}
		}
		if _, err := os.Stat(filepath.Join(writable, "should-not-write")); !os.IsNotExist(err) {
			t.Fatalf("snapshot was writable from the container (stat err=%v)", err)
		}
		liveWaitForNoContainers(t)
	})

	t.Run("network disabled and host environment not passed", func(t *testing.T) {
		const canary = "live-canary-secret-must-not-enter-container"
		t.Setenv("PROOFGATE_LIVE_CANARY_SECRET", canary)
		script := `if [ -n "$PROOFGATE_LIVE_CANARY_SECRET" ]; then echo CANARY_LEAK; exit 42; fi
if wget -T 3 -q -O /dev/null http://example.com 2>/dev/null; then echo NETWORK_ALLOWED; exit 42; fi
echo NETWORK_BLOCKED
`
		s := spec
		s.Command = []string{"sh", "-c", script}
		res, err := runner.Run(ctx, s)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		logText := string(res.Log)
		if res.ExitCode != 0 || !strings.Contains(logText, "NETWORK_BLOCKED") {
			t.Fatalf("network/secret run exit=%d log:\n%s", res.ExitCode, logText)
		}
		if strings.Contains(logText, "CANARY_LEAK") || strings.Contains(logText, canary) {
			t.Fatalf("host canary reached the container:\n%s", logText)
		}
		if strings.Contains(logText, "NETWORK_ALLOWED") {
			t.Fatalf("container had network access:\n%s", logText)
		}
		liveWaitForNoContainers(t)
	})

	t.Run("timeout is recorded and container is removed", func(t *testing.T) {
		s := spec
		s.Command = []string{"sh", "-c", "sleep 30"}
		s.Limits.TimeoutSeconds = 1
		start := time.Now()
		res, err := runner.Run(ctx, s)
		if err != nil {
			t.Fatalf("timeout Run returned error: %v", err)
		}
		if !res.TimedOut || res.ExitCode != -1 {
			t.Fatalf("result = %+v, want TimedOut and exit -1", res)
		}
		if elapsed := time.Since(start); elapsed > 15*time.Second {
			t.Fatalf("timeout cleanup took too long: %s", elapsed)
		}
		liveWaitForNoContainers(t)
	})
}

// TestLiveStrongerIsolation is an opt-in host check for the isolation profiles
// that cannot be installed on the standard CI runner. It requires
// PROOFGATE_LIVE_IMAGE and PROOFGATE_LIVE_ISOLATION (docker, docker_rootless,
// gvisor or other). For other, PROOFGATE_LIVE_CONTAINER_RUNTIME must name a
// runtime registered with the Docker daemon (for example kata-runtime).
func TestLiveStrongerIsolation(t *testing.T) {
	profile := os.Getenv("PROOFGATE_LIVE_ISOLATION")
	if profile == "" {
		t.Skip("PROOFGATE_LIVE_ISOLATION is not set; live stronger-isolation checks are opt-in")
	}
	image := os.Getenv("PROOFGATE_LIVE_IMAGE")
	if image == "" {
		t.Skip("PROOFGATE_LIVE_IMAGE is not set; live Docker tests are opt-in")
	}
	runner := NewDocker(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := runner.Check(ctx); err != nil {
		t.Fatalf("Docker is required for live isolation test but Check failed: %v", err)
	}
	spec := Spec{
		ImageRef:      image,
		Command:       []string{"sh", "-c", "printf stronger-isolation-ok"},
		WorkingDir:    "/workspace",
		SnapshotDir:   liveSnapshot(t),
		Limits:        model.Limits{TimeoutSeconds: 20, MemoryMB: 128, CPUMillis: 500},
		PidsLimit:     64,
		TmpfsMB:       32,
		LogLimitBytes: 128 << 10,
	}
	switch profile {
	case "docker":
	case "gvisor":
		if err := runner.CheckRuntime(ctx, "runsc"); err != nil {
			t.Fatalf("gvisor requires runsc: %v", err)
		}
		spec.Runtime = "runsc"
	case "docker_rootless":
		if err := runner.CheckRootless(ctx); err != nil {
			t.Fatalf("docker_rootless requires a rootless daemon: %v", err)
		}
	case "other":
		runtimeName := os.Getenv("PROOFGATE_LIVE_CONTAINER_RUNTIME")
		if runtimeName == "" {
			t.Fatal("PROOFGATE_LIVE_CONTAINER_RUNTIME is required for PROOFGATE_LIVE_ISOLATION=other")
		}
		if err := runner.CheckRuntime(ctx, runtimeName); err != nil {
			t.Fatalf("container runtime %q is unavailable: %v", runtimeName, err)
		}
		spec.Runtime = runtimeName
	default:
		t.Fatalf("unsupported PROOFGATE_LIVE_ISOLATION %q (want docker, docker_rootless, gvisor or other)", profile)
	}
	res, err := runner.Run(ctx, spec)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 || res.TimedOut || !strings.Contains(string(res.Log), "stronger-isolation-ok") {
		t.Fatalf("isolation run exit=%d timedout=%t log=%q", res.ExitCode, res.TimedOut, res.Log)
	}
	t.Cleanup(func() {
		out, err := exec.Command("docker", "ps", "-a", "--filter", "label=proofgate.managed=true", "--format", "{{.Names}}").Output()
		if err != nil {
			return
		}
		for _, name := range strings.Fields(string(out)) {
			_ = exec.Command("docker", "rm", "-f", name).Run()
		}
	})
	liveWaitForNoContainers(t)
}

func liveSnapshot(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// t.TempDir is 0700; the container runs as UID 65534 and must be able to
	// traverse the snapshot root, just as workspace.Prepare makes it.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "probe.txt"), []byte("snapshot-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func liveManagedContainers(t *testing.T) []string {
	t.Helper()
	out, err := exec.Command("docker", "ps", "-a", "--filter", "label=proofgate.managed=true", "--format", "{{.Names}}").CombinedOutput()
	if err != nil {
		t.Fatalf("list managed containers: %v\n%s", err, out)
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func liveWaitForNoContainers(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		names := liveManagedContainers(t)
		if len(names) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("managed containers remain after run: %v", names)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
