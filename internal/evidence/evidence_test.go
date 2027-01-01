package evidence

import (
	"bytes"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proofgate/internal/model"
)

func repeatHex(ch string, n int) string { return strings.Repeat(ch, n) }

func sampleInput() BuildInput {
	return BuildInput{
		Generator: model.Generator{Name: "proofgate", Version: "test-version"},
		Subject: model.Subject{
			Repo:            "github.com/example/demo",
			BaseCommit:      repeatHex("a", 40),
			HeadCommit:      repeatHex("b", 40),
			BaseImageDigest: "sha256:" + repeatHex("c", 64),
		},
		Claim: model.Claim{
			Summary:      "A demo claim about a malformed coupon input.",
			Source:       model.SourceManual,
			ReportURL:    "https://example.invalid/reports/pg-0001",
			ReportSHA256: repeatHex("d", 64),
		},
		Verdict: model.VerdictReproduced,
		Environment: model.Environment{
			Runner:    "docker/test",
			Isolation: "docker",
			Network:   "disabled",
			OS:        "linux",
			Arch:      "amd64",
			Limits:    &model.Limits{TimeoutSeconds: 30, MemoryMB: 256, CPUMillis: 500},
		},
		Recipe: model.Recipe{
			Type:                   model.RecipeShell,
			Command:                []string{"sh", "-c", "exit 1"},
			RunsPerPhase:           2,
			WorkingDir:             "/workspace",
			ExpectedBeforeExitCode: 1,
			ExpectedAfterExitCode:  0,
		},
		Runs: []RunInput{
			{
				Phase:      model.PhaseBefore,
				Index:      1,
				ExitCode:   1,
				DurationMS: 5,
				StartedAt:  time.Date(2026, 12, 16, 1, 2, 3, 0, time.UTC),
				Outcome:    model.OutcomeVulnerableSignal,
				Signal:     "exit code 1 matched the expected vulnerable exit code",
				Log:        []byte("panic: boom\npassword=hunter2\n"),
			},
			{
				Phase:      model.PhaseBefore,
				Index:      2,
				ExitCode:   1,
				DurationMS: 6,
				StartedAt:  time.Date(2026, 12, 16, 1, 2, 4, 0, time.UTC),
				Outcome:    model.OutcomeVulnerableSignal,
				Signal:     "exit code 1 matched the expected vulnerable exit code",
				Log:        []byte("panic: boom again\n"),
			},
		},
		Limitations: []string{
			"This verification covers only the recorded conditions.",
			"not_reproduced does not mean the report is false; it only means the signal was not observed under these conditions.",
		},
		CreatedAt:       time.Date(2026, 12, 16, 1, 2, 5, 0, time.UTC),
		LogExcerptBytes: 64,
	}
}

func sealedBuilt(t *testing.T, in BuildInput) *Built {
	t.Helper()
	built, err := Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := Seal(built.Bundle); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return built
}

func TestBuildWriteAndVerify(t *testing.T) {
	built := sealedBuilt(t, sampleInput())
	b := built.Bundle
	if len(b.BundleID) != 64 || len(b.Runs) != 2 || len(b.Artifacts) != 2 {
		t.Fatalf("bundle shape: id=%q runs=%d artifacts=%d", b.BundleID, len(b.Runs), len(b.Artifacts))
	}
	if b.SchemaVersion != model.SchemaVersion {
		t.Fatalf("schema version = %q", b.SchemaVersion)
	}
	if b.CreatedAt != "2026-12-16T01:02:05Z" {
		t.Fatalf("created_at = %q", b.CreatedAt)
	}
	if b.Runs[0].StartedAt != "2026-12-16T01:02:03Z" {
		t.Fatalf("started_at = %q", b.Runs[0].StartedAt)
	}
	if strings.Contains(b.Runs[0].LogExcerpt, "hunter2") || strings.Contains(b.Runs[0].LogExcerpt, "password=") && !strings.Contains(b.Runs[0].LogExcerpt, "[REDACTED]") {
		t.Fatalf("excerpt was not redacted: %q", b.Runs[0].LogExcerpt)
	}
	if !b.Artifacts[0].Redacted || b.Artifacts[0].Redacted != strings.Contains(b.Artifacts[0].Description, "redacted") {
		t.Fatalf("redacted flags inconsistent: %+v", b.Artifacts[0])
	}
	logBytes := built.Files["logs/before-1.log"]
	if strings.Contains(string(logBytes), "hunter2") {
		t.Fatalf("stored log leaked canary: %q", logBytes)
	}
	if !strings.Contains(string(logBytes), "password=[REDACTED]") {
		t.Fatalf("redaction did not keep key name: %q", logBytes)
	}
	sum := sha256.Sum256(logBytes)
	if b.Runs[0].LogSHA256 != hex.EncodeToString(sum[:]) || b.Artifacts[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("log hashes do not match stored bytes")
	}
	if b.Artifacts[0].SizeBytes != int64(len(logBytes)) {
		t.Fatal("artifact size mismatch")
	}
	if err := Validate(b); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	dir := filepath.Join(t.TempDir(), "bundle")
	if err := built.Write(dir); err != nil {
		t.Fatalf("Write: %v", err)
	}
	for _, rel := range []string{"bundle.json", "bundle.md", "logs/before-1.log", "logs/before-2.log"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Errorf("missing output %s: %v", rel, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := VerifyBundleJSON(raw, nil)
	if err != nil {
		t.Fatalf("VerifyBundleJSON: %v", err)
	}
	if parsed.BundleID != b.BundleID || parsed.Verdict != model.VerdictReproduced {
		t.Fatalf("round-trip bundle differs: %+v", parsed)
	}
	if bytes.Contains(raw, []byte("hunter2")) {
		t.Fatal("canary leaked into bundle.json")
	}
	md, err := os.ReadFile(filepath.Join(dir, "bundle.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# ProofGate evidence bundle", "reproduced", b.BundleID, "This verification covers only the recorded conditions."} {
		if !strings.Contains(string(md), want) {
			t.Errorf("bundle.md missing %q", want)
		}
	}
	if strings.Contains(string(md), "hunter2") {
		t.Fatal("canary leaked into bundle.md")
	}
}

func TestBuildTruncationAndExcerptCap(t *testing.T) {
	in := sampleInput()
	in.Runs[0].Log = []byte("0123456789")
	in.Runs[0].LogTruncated = true
	in.LogExcerptBytes = 4
	built := sealedBuilt(t, in)
	b := built.Bundle
	stored := string(built.Files["logs/before-1.log"])
	if !strings.Contains(stored, "0123456789") || !strings.Contains(stored, TruncationMarker) {
		t.Fatalf("stored log = %q", stored)
	}
	if got := b.Runs[0].LogExcerpt; !strings.HasPrefix(got, "0123") || len(got) > 4 {
		t.Fatalf("excerpt = %q (cap 4)", got)
	}
	foundTruncLimit := false
	for _, lim := range b.Limitations {
		if lim == TruncationLimitation {
			foundTruncLimit = true
		}
	}
	if !foundTruncLimit {
		t.Fatalf("truncation limitation missing: %v", b.Limitations)
	}
	if !strings.Contains(b.Artifacts[0].Description, "truncated") {
		t.Fatalf("artifact description = %q", b.Artifacts[0].Description)
	}
}

func TestBuildLogArtifactRedactionAndTruncation(t *testing.T) {
	in := sampleInput()
	in.BuildLog = &BuildLogInput{
		Data:        []byte("Step 1/2 token=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nlast line\n"),
		Truncated:   true,
		Description: "Output of sandbox image build",
	}
	built := sealedBuilt(t, in)
	b := built.Bundle
	if len(b.Artifacts) != 3 {
		t.Fatalf("artifacts = %d, want 3 (2 runs + build log)", len(b.Artifacts))
	}
	buildArtifact := b.Artifacts[2]
	if buildArtifact.Path != "logs/build.log" || !buildArtifact.Redacted || !strings.Contains(buildArtifact.Description, "redacted") || !strings.Contains(buildArtifact.Description, "truncated") {
		t.Fatalf("build log artifact = %+v", buildArtifact)
	}
	stored := string(built.Files["logs/build.log"])
	if strings.Contains(stored, "ghp_aaaaaaaa") || !strings.Contains(stored, "[REDACTED]") {
		t.Fatalf("build log was not redacted: %q", stored)
	}
	if !strings.Contains(stored, TruncationMarker) {
		t.Fatalf("build log missing truncation marker: %q", stored)
	}
	sum := sha256.Sum256([]byte(stored))
	if buildArtifact.SHA256 != hex.EncodeToString(sum[:]) || buildArtifact.SizeBytes != int64(len(stored)) {
		t.Fatalf("build log artifact hash/size mismatch: %+v", buildArtifact)
	}
	foundTruncLimit := false
	for _, lim := range b.Limitations {
		if lim == TruncationLimitation {
			foundTruncLimit = true
		}
	}
	if !foundTruncLimit {
		t.Fatalf("truncation limitation missing for truncated build log: %v", b.Limitations)
	}
	dir := filepath.Join(t.TempDir(), "bundle")
	if err := built.Write(dir); err != nil {
		t.Fatalf("Write: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "logs", "build.log"))
	if err != nil {
		t.Fatalf("read build log: %v", err)
	}
	if string(raw) != stored {
		t.Fatalf("written build log differs from stored bytes")
	}
	jsonRaw, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(jsonRaw, []byte("ghp_aaaaaaaa")) {
		t.Fatal("build log canary leaked into bundle.json")
	}

	// An empty-but-present build log still produces an artifact.
	in2 := sampleInput()
	in2.BuildLog = &BuildLogInput{}
	built2 := sealedBuilt(t, in2)
	if len(built2.Bundle.Artifacts) != 3 || built2.Bundle.Artifacts[2].Path != "logs/build.log" || built2.Bundle.Artifacts[2].SizeBytes != 0 {
		t.Fatalf("empty build log artifacts = %+v", built2.Bundle.Artifacts)
	}

	// The optional assistant action log has its own artifact path and honors
	// the caller-declared redacted flag.
	in3 := sampleInput()
	in3.AssistLog = &BuildLogInput{
		Data:        []byte("step 1: action=run token=[REDACTED]\n"),
		Truncated:   true,
		Description: "Output of agent-assisted completion",
		Redacted:    true,
	}
	built3 := sealedBuilt(t, in3)
	if len(built3.Bundle.Artifacts) != 3 {
		t.Fatalf("assist log artifacts = %d, want 3", len(built3.Bundle.Artifacts))
	}
	assistArtifact := built3.Bundle.Artifacts[2]
	if assistArtifact.Path != "logs/assist.log" || !assistArtifact.Redacted || !strings.Contains(assistArtifact.Description, "truncated") {
		t.Fatalf("assist log artifact = %+v", assistArtifact)
	}
	if !strings.Contains(string(built3.Files["logs/assist.log"]), TruncationMarker) {
		t.Fatalf("assist log missing truncation marker")
	}

	// The exported redaction helper matches stored-log behavior and is
	// idempotent.
	redacted, changed := RedactLog([]byte("api_token=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"))
	if !changed || strings.Contains(string(redacted), "ghp_aaaaaaaa") || !strings.Contains(string(redacted), "[REDACTED]") {
		t.Fatalf("RedactLog = %q changed=%v", redacted, changed)
	}
	again, changedAgain := RedactLog(redacted)
	if changedAgain || !bytes.Equal(again, redacted) {
		t.Fatalf("RedactLog not idempotent: %q changed=%v", again, changedAgain)
	}
}

func TestBundleIDIsDeterministicAcrossTiming(t *testing.T) {
	a := sealedBuilt(t, sampleInput())
	in := sampleInput()
	in.CreatedAt = in.CreatedAt.Add(72 * time.Hour)
	in.Runs[0].DurationMS = 9999
	in.Runs[0].StartedAt = in.Runs[0].StartedAt.Add(time.Minute)
	in.Runs[1].DurationMS = 42
	b := sealedBuilt(t, in)
	if a.Bundle.BundleID != b.Bundle.BundleID {
		t.Fatalf("same observations but different IDs:\n%s\n%s", a.Bundle.BundleID, b.Bundle.BundleID)
	}
	// Changing a recorded observation, log, or recipe must change the id.
	changes := map[string]func(*BuildInput){
		"verdict":   func(in *BuildInput) { in.Verdict = model.VerdictInconclusive },
		"outcome":   func(in *BuildInput) { in.Runs[0].Outcome = model.OutcomeError },
		"exit code": func(in *BuildInput) { in.Runs[0].ExitCode = 2 },
		"log":       func(in *BuildInput) { in.Runs[0].Log = []byte("different output") },
		"recipe":    func(in *BuildInput) { in.Recipe.Command = []string{"sh", "-c", "exit 2"} },
		"claim":     func(in *BuildInput) { in.Claim.Summary = "A different claim." },
		"subject":   func(in *BuildInput) { in.Subject.BaseCommit = repeatHex("e", 40) },
	}
	for name, mutate := range changes {
		t.Run(name, func(t *testing.T) {
			in := sampleInput()
			mutate(&in)
			// The recipe/claim changes may make the verdict inconsistent with
			// the runs, but identity must still reflect the changed content.
			built, err := Build(in)
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			if err := Seal(built.Bundle); err != nil {
				t.Fatalf("Seal: %v", err)
			}
			if built.Bundle.BundleID == a.Bundle.BundleID {
				t.Fatalf("changing %s did not change bundle_id", name)
			}
		})
	}
}

func TestSealSignVerifyAndTamper(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	built := sealedBuilt(t, sampleInput())
	if built.Bundle.Signature != nil {
		t.Fatal("sealed bundle unexpectedly signed")
	}
	if err := Sign(built.Bundle, priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	sig := built.Bundle.Signature
	if sig == nil || sig.Scheme != model.SignatureEd25519 || sig.KeyID != PublicKeyID(pub) {
		t.Fatalf("signature = %+v", sig)
	}
	if _, err := base64.StdEncoding.DecodeString(sig.SignatureB64); err != nil {
		t.Fatalf("signature not base64: %v", err)
	}
	if err := VerifySignature(built.Bundle, pub); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	raw, err := Marshal(built.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundleJSON(raw, pub); err != nil {
		t.Fatalf("VerifyBundleJSON signed: %v", err)
	}
	if _, err := VerifyBundleJSON(raw, nil); err != nil {
		t.Fatalf("VerifyBundleJSON signed without key: %v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(built.Bundle, otherPub); err == nil {
		t.Fatal("signature verified with wrong public key")
	}
	if _, err := VerifyBundleJSON(raw, otherPub); err == nil {
		t.Fatal("VerifyBundleJSON accepted wrong public key")
	}

	// Tampering with a covered field and recomputing bundle_id must still fail
	// signature verification. Without a key, the same re-sealed bundle passes
	// ID consistency, which is exactly why bundle_id is not authenticity.
	tampered := *built.Bundle
	tampered.Verdict = model.VerdictNotReproduced
	tampered.BundleID = ""
	id, err := ComputeBundleID(&tampered)
	if err != nil {
		t.Fatal(err)
	}
	tampered.BundleID = id
	if err := VerifySignature(&tampered, pub); err == nil {
		t.Fatal("signature verified after verdict tamper + re-seal")
	}
	tamperedRaw, _ := Marshal(&tampered)
	if _, err := VerifyBundleJSON(tamperedRaw, pub); err == nil {
		t.Fatal("VerifyBundleJSON with key accepted re-sealed tamper")
	}
	if _, err := VerifyBundleJSON(tamperedRaw, nil); err != nil {
		t.Fatalf("unsigned-style verification should pass ID check for re-sealed content: %v", err)
	}

	// Tampering only created_at changes the signing payload but not bundle_id.
	createdTampered := *built.Bundle
	createdTampered.CreatedAt = "2030-01-01T00:00:00Z"
	if err := VerifySignature(&createdTampered, pub); err == nil {
		t.Fatal("signature verified after created_at tamper")
	}

	// Tampering signature bytes must fail.
	badSig := *sig
	badBytes, _ := base64.StdEncoding.DecodeString(sig.SignatureB64)
	badBytes[0] ^= 0xff
	badSig.SignatureB64 = base64.StdEncoding.EncodeToString(badBytes)
	bad := *built.Bundle
	bad.Signature = &badSig
	if err := VerifySignature(&bad, pub); err == nil {
		t.Fatal("signature verified after signature-byte tamper")
	}

	// A missing signature is rejected when a key is supplied.
	unsigned := *built.Bundle
	unsigned.Signature = nil
	unsignedRaw, _ := Marshal(&unsigned)
	if _, err := VerifyBundleJSON(unsignedRaw, pub); err == nil {
		t.Fatal("VerifyBundleJSON with key accepted unsigned bundle")
	}
}

func TestVerifyBundleJSONRejectsMalformedAndTampered(t *testing.T) {
	built := sealedBuilt(t, sampleInput())
	raw, err := Marshal(built.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	mustFail := map[string]string{
		"empty":           "",
		"not object":      `[]`,
		"trailing data":   string(raw) + `{}`,
		"duplicate keys":  strings.Replace(string(raw), `"verdict": "reproduced",`, `"verdict": "reproduced", "verdict": "not_reproduced",`, 1),
		"unknown field":   strings.Replace(string(raw), `"schema_version": "0.1.0",`, `"schema_version": "0.1.0", "extra": 1,`, 1),
		"wrong case":      strings.Replace(string(raw), `"verdict": "reproduced",`, `"Verdict": "reproduced",`, 1),
		"verdict tamper":  strings.Replace(string(raw), `"verdict": "reproduced",`, `"verdict": "not_reproduced",`, 1),
		"bad date format": strings.Replace(string(raw), `"created_at": "2026-12-16T01:02:05Z",`, `"created_at": "not-a-date",`, 1),
		"bad outcome":     strings.Replace(string(raw), `"outcome": "vulnerable_signal"`, `"outcome": "something_else"`, 1),
	}
	for name, data := range mustFail {
		t.Run(name, func(t *testing.T) {
			if name == "empty" || name == "not object" || name == "trailing data" || name == "duplicate keys" || name == "unknown field" || name == "wrong case" || name == "verdict tamper" || name == "bad date format" || name == "bad outcome" {
				if data == string(raw) {
					t.Fatalf("test mutation %q did not change the bundle", name)
				}
			}
			if _, err := VerifyBundleJSON([]byte(data), nil); err == nil {
				t.Fatalf("VerifyBundleJSON accepted %s", name)
			}
		})
	}

	// No signature required when no key is supplied.
	if _, err := VerifyBundleJSON(raw, nil); err != nil {
		t.Fatalf("valid unsigned bundle rejected: %v", err)
	}

	// Validate catches schema problems but does not enforce bundle_id.
	bad := *built.Bundle
	bad.BundleID = strings.Repeat("0", 64)
	if err := Validate(&bad); err != nil {
		t.Fatalf("Validate should be schema-only: %v", err)
	}
	badRaw, _ := Marshal(&bad)
	if _, err := VerifyBundleJSON(badRaw, nil); err == nil {
		t.Fatal("VerifyBundleJSON accepted mismatched bundle_id")
	}
}

func TestKeyPairRoundTripAndPEMValidation(t *testing.T) {
	privPEM, pubPEM, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	priv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	derived, ok := priv.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(derived, pub) {
		t.Fatal("derived public key does not match PEM public key")
	}
	if PublicKeyID(pub) != PublicKeyID(derived) || len(PublicKeyID(pub)) != 64 || PublicKeyID(ed25519.PublicKey{1}) != "" {
		t.Fatal("PublicKeyID behavior unexpected")
	}
	badPEM := [][]byte{
		nil,
		[]byte("not pem"),
		[]byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"),
		append(append([]byte(nil), pubPEM...), []byte("trailing")...),
	}
	for i, data := range badPEM {
		if _, err := ParsePublicKeyPEM(data); err == nil {
			t.Errorf("ParsePublicKeyPEM(%d) unexpectedly succeeded", i)
		}
	}
	if _, err := ParsePrivateKeyPEM(pubPEM); err == nil {
		t.Fatal("ParsePrivateKeyPEM accepted a public key")
	}
	if _, err := ParsePublicKeyPEM(privPEM); err == nil {
		t.Fatal("ParsePublicKeyPEM accepted a private key")
	}
}

func TestBuildRejectsInvalidInputs(t *testing.T) {
	cases := map[string]func(*BuildInput){
		"no runs":          func(in *BuildInput) { in.Runs = nil },
		"bad phase":        func(in *BuildInput) { in.Runs[0].Phase = "during" },
		"zero index":       func(in *BuildInput) { in.Runs[0].Index = 0 },
		"duplicate run":    func(in *BuildInput) { in.Runs[1].Index = 1 },
		"bad verdict":      func(in *BuildInput) { in.Verdict = "maybe" },
		"empty limitation": func(in *BuildInput) { in.Limitations = []string{"ok", "  "} },
		"negative excerpt": func(in *BuildInput) { in.LogExcerptBytes = -1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := sampleInput()
			mutate(&in)
			if _, err := Build(in); err == nil {
				t.Fatalf("Build accepted %s", name)
			}
		})
	}
}

func TestBuildDefaultsLimitationsAndTruncationDeduplication(t *testing.T) {
	in := sampleInput()
	in.Limitations = nil
	built := sealedBuilt(t, in)
	if len(built.Bundle.Limitations) != 1 || built.Bundle.Limitations[0] != DefaultLimitation {
		t.Fatalf("default limitation = %v", built.Bundle.Limitations)
	}
	in = sampleInput()
	in.Limitations = append(in.Limitations, TruncationLimitation)
	in.Runs[0].LogTruncated = true
	built = sealedBuilt(t, in)
	count := 0
	for _, lim := range built.Bundle.Limitations {
		if lim == TruncationLimitation {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("truncation limitation count = %d", count)
	}
}

func TestWriteRejectsUnsafeOrInconsistentFiles(t *testing.T) {
	tests := map[string]func(*Built){
		"traversal": func(b *Built) {
			b.Files["../escape.log"] = []byte("x")
			b.Bundle.Artifacts = append(b.Bundle.Artifacts, model.Artifact{Path: "../escape.log", SHA256: sha256Hex([]byte("x")), MediaType: "text/plain", SizeBytes: 1})
		},
		"undeclared file": func(b *Built) {
			b.Files["logs/extra.log"] = []byte("x")
		},
		"hash mismatch": func(b *Built) {
			b.Files["logs/before-2.log"] = []byte("tampered file bytes")
		},
		"reserved file": func(b *Built) {
			b.Files["bundle.json"] = []byte("x")
			b.Bundle.Artifacts = append(b.Bundle.Artifacts, model.Artifact{Path: "bundle.json", SHA256: sha256Hex([]byte("x")), MediaType: "text/plain", SizeBytes: 1})
		},
		"backslash": func(b *Built) {
			b.Files["logs\\evil.log"] = []byte("x")
		},
		"windows device": func(b *Built) {
			b.Files["logs/CON.log"] = []byte("x")
			b.Bundle.Artifacts = append(b.Bundle.Artifacts, model.Artifact{Path: "logs/CON.log", SHA256: sha256Hex([]byte("x")), MediaType: "text/plain", SizeBytes: 1})
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			built := sealedBuilt(t, sampleInput())
			mutate(built)
			// Re-seal so Write's path/file checks are what reject the input
			// where Seal does not already catch it.
			if err := Seal(built.Bundle); err == nil {
				dir := filepath.Join(t.TempDir(), "out")
				if err := built.Write(dir); err == nil {
					t.Fatalf("Write accepted %s", name)
				}
				if _, err := os.Stat(dir); err == nil {
					if _, readErr := os.ReadFile(filepath.Join(dir, "bundle.json")); readErr == nil {
						t.Fatalf("Write left a committed bundle.json for rejected %s", name)
					}
				}
			}
		})
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestWriteRefusesSymlinkedDirectories(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(out, "logs")); err != nil {
		t.Skipf("cannot create symlink on this host: %v", err)
	}
	built := sealedBuilt(t, sampleInput())
	if err := built.Write(out); err == nil {
		t.Fatal("Write followed a symlinked logs directory")
	}
	if _, err := os.Stat(filepath.Join(target, "before-1.log")); err == nil {
		t.Fatal("Write escaped the output directory through the symlink")
	}
}

func TestRenderMarkdownEscapesUntrustedContent(t *testing.T) {
	in := sampleInput()
	in.Verdict = model.VerdictNotReproduced
	in.Runs[0].Outcome = model.OutcomeNoVulnerableSignal
	in.Runs[1].Outcome = model.OutcomeNoVulnerableSignal
	in.Claim.Summary = "# Heading\n<script>alert(1)</script> [link](https://evil.invalid) | pipe"
	in.Recipe.Command = []string{"sh", "-c", "echo a|b"}
	built := sealedBuilt(t, in)
	md := RenderMarkdown(built.Bundle)
	if want := "> `#` Heading `<script>alert(1)</script>` `[link](https://evil.invalid)` `|` pipe\n"; !strings.Contains(md, want) {
		t.Fatalf("Markdown summary line is not %q:\n%s", want, md)
	}
	if want := "| `[\"sh\",\"-c\",\"echo a`\\|`b\"]` |"; !strings.Contains(md, want) {
		t.Fatalf("Markdown command cell is not %q:\n%s", want, md)
	}
	if !strings.Contains(md, "does **not** mean the report is false") {
		t.Fatalf("Markdown missing escaped summary or not_reproduced scope statement:\n%s", md)
	}
	for _, limitation := range built.Bundle.Limitations {
		escaped := mdText(limitation)
		if !strings.Contains(md, "- "+escaped) {
			t.Errorf("Markdown missing limitation %q", limitation)
		}
	}
	if !strings.Contains(md, "`not_reproduced`") {
		t.Fatal("Markdown missing verdict")
	}
}

func TestMarshalIsDeterministicAndRoundTrips(t *testing.T) {
	built := sealedBuilt(t, sampleInput())
	a, err := Marshal(built.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Marshal(built.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("Marshal is not deterministic")
	}
	if !bytes.HasSuffix(a, []byte("\n")) {
		t.Fatal("Marshal should end with newline")
	}
	var parsed model.Bundle
	if err := json.Unmarshal(a, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	id, err := ComputeBundleID(&parsed)
	if err != nil {
		t.Fatal(err)
	}
	if id != built.Bundle.BundleID {
		t.Fatal("bundle id changed across a JSON round trip")
	}
}

func TestShippedExampleBundle(t *testing.T) {
	examplesDir := filepath.Join("..", "..", "examples")
	raw, err := os.ReadFile(filepath.Join(examplesDir, "evidence-bundle.example.json"))
	if err != nil {
		t.Fatalf("read shipped example: %v", err)
	}
	b, err := VerifyBundleJSON(raw, nil)
	if err != nil {
		t.Fatalf("shipped example bundle failed verification: %v", err)
	}
	if b.Verdict != model.VerdictReproduced || b.PatchCheck == nil || !b.PatchCheck.Passed {
		t.Fatalf("shipped example has unexpected verdict/patch: %s %+v", b.Verdict, b.PatchCheck)
	}
	for _, artifact := range b.Artifacts {
		data, err := os.ReadFile(filepath.Join(examplesDir, filepath.FromSlash(artifact.Path)))
		if err != nil {
			t.Errorf("artifact %s: %v", artifact.Path, err)
			continue
		}
		if got := sha256Hex(data); got != artifact.SHA256 || int64(len(data)) != artifact.SizeBytes {
			t.Errorf("artifact %s does not match its recorded hash/size", artifact.Path)
		}
	}
	md, err := os.ReadFile(filepath.Join(examplesDir, "evidence-bundle.example.md"))
	if err != nil {
		t.Fatalf("read shipped example Markdown: %v", err)
	}
	if string(md) != RenderMarkdown(b) {
		t.Fatal("examples/evidence-bundle.example.md is out of date with RenderMarkdown; regenerate it")
	}
}

func TestWriteCanReplaceExistingOutputs(t *testing.T) {
	built := sealedBuilt(t, sampleInput())
	dir := t.TempDir()
	if err := built.Write(dir); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	if err := built.Write(dir); err != nil {
		t.Fatalf("second Write over existing output: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundleJSON(raw, nil); err != nil {
		t.Fatalf("bundle after rewrite did not verify: %v", err)
	}
}
