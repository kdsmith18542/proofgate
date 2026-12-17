package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"proofgate/internal/evidence"
	"proofgate/internal/model"
)

func runKeygen(args []string, stdout, stderr io.Writer) int {
	if hasHelpFlag(args) {
		printKeygenUsage(stdout)
		return ExitOK
	}
	fs := flag.NewFlagSet("proofgate keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printKeygenUsage(fs.Output()) }
	outDir := filepath.Join(".proofgate", "keys")
	scheme := model.SignatureEd25519
	fs.StringVar(&outDir, "out", outDir, "output directory")
	fs.StringVar(&scheme, "scheme", scheme, "key scheme: ed25519 (default) or hybrid (ed25519+ml-dsa-65)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitError
	}
	if fs.NArg() > 0 {
		return usageError(stderr, "keygen: unexpected positional argument %q", fs.Arg(0))
	}
	if outDir == "" {
		return usageError(stderr, "keygen: --out must not be empty")
	}

	var (
		privateName, publicName, display string
		generate                         func() ([]byte, []byte, error)
	)
	switch scheme {
	case model.SignatureEd25519:
		privateName, publicName = "ed25519-private.pem", "ed25519-public.pem"
		display = "Ed25519"
		generate = evidence.GenerateKeyPair
	case "hybrid", model.SignatureHybridEd25519MLDSA65:
		privateName, publicName = "hybrid-private.pem", "hybrid-public.pem"
		display = "hybrid Ed25519 + ML-DSA-65 (scheme " + model.SignatureHybridEd25519MLDSA65 + ")"
		generate = evidence.GenerateHybridKeyPair
	default:
		return usageError(stderr, "keygen: --scheme must be %q or %q, got %q", model.SignatureEd25519, "hybrid", scheme)
	}

	absDir, err := filepath.Abs(outDir)
	if err != nil {
		return usageError(stderr, "keygen: resolve output directory: %v", err)
	}
	privatePath := filepath.Join(absDir, privateName)
	publicPath := filepath.Join(absDir, publicName)

	for _, p := range []string{privatePath, publicPath} {
		if _, statErr := os.Stat(p); statErr == nil {
			return usageError(stderr, "keygen: refusing to overwrite existing key file %s", p)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return usageError(stderr, "keygen: inspect %s: %v", p, statErr)
		}
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return usageError(stderr, "keygen: create %s: %v", absDir, err)
	}

	privatePEM, publicPEM, err := generate()
	if err != nil {
		return usageError(stderr, "keygen: generate key pair: %v", err)
	}
	if err := writeKeyFileExclusive(privatePath, privatePEM, 0o600, "private key"); err != nil {
		return usageError(stderr, "keygen: %v", err)
	}
	if err := writeKeyFileExclusive(publicPath, publicPEM, 0o644, "public key"); err != nil {
		_ = os.Remove(privatePath)
		return usageError(stderr, "keygen: %v", err)
	}
	pub, err := evidence.ParseVerificationKeyPEM(publicPEM)
	if err != nil {
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return usageError(stderr, "keygen: internal error reading generated public key: %v", err)
	}
	keyID := pub.KeyID()
	if keyID == "" {
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return usageError(stderr, "keygen: internal error deriving key id")
	}

	fmt.Fprintf(stdout, "Generated %s key pair\n  private: %s\n  public:  %s\n  key id:  %s\n\nKeep the private key secret; never commit it. Share only the public key with verifiers.\n",
		display, privatePath, publicPath, keyID)
	return ExitOK
}

// writeKeyFileExclusive creates path with O_EXCL and the requested mode. It
// removes the partial file on any write or close failure so keygen never
// leaves a truncated key behind.
func writeKeyFileExclusive(path string, data []byte, mode os.FileMode, label string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", label, err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write %s: %w", label, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close %s: %w", label, err)
	}
	return nil
}

func runBundle(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printBundleUsage(stderr)
		return ExitError
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printBundleUsage(stdout)
		return ExitOK
	}
	if args[0] != "verify" {
		return usageError(stderr, "bundle: unknown subcommand %q (expected \"verify\")", args[0])
	}
	return runBundleVerify(args[1:], stdout, stderr)
}

func runBundleVerify(args []string, stdout, stderr io.Writer) int {
	if hasHelpFlag(args) {
		printBundleUsage(stdout)
		return ExitOK
	}
	fs := flag.NewFlagSet("proofgate bundle verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printBundleUsage(fs.Output()) }
	bundlePath := ""
	var publicKeyPaths repeatedStringFlag
	var revokedKeyFlagIDs repeatedStringFlag
	revokedKeysFile := ""
	allowMissingArtifacts := false
	fs.StringVar(&bundlePath, "bundle", "", "path to bundle.json (required)")
	fs.Var(&publicKeyPaths, "public-key", "public key PEM (repeatable for rotation; Ed25519 or hybrid Ed25519 + ML-DSA-65)")
	fs.Var(&revokedKeyFlagIDs, "revoked-key-id", "revoked 64-hex key id (repeatable; requires --public-key)")
	fs.StringVar(&revokedKeysFile, "revoked-keys-file", "", "file of revoked key ids, one 64-hex id per line (# comments allowed)")
	fs.BoolVar(&allowMissingArtifacts, "allow-missing-artifacts", false, "warn instead of failing when an artifact file (e.g. a run log) is absent beside bundle.json; files that are present are still checked")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitError
	}
	if fs.NArg() > 0 {
		return usageError(stderr, "bundle verify: unexpected positional argument %q", fs.Arg(0))
	}
	if bundlePath == "" {
		return usageError(stderr, "bundle verify requires --bundle FILE")
	}
	if (len(revokedKeyFlagIDs) > 0 || revokedKeysFile != "") && len(publicKeyPaths) == 0 {
		return usageError(stderr, "bundle verify: --revoked-key-id and --revoked-keys-file require at least one --public-key")
	}
	data, err := os.ReadFile(bundlePath)
	if err != nil {
		return usageError(stderr, "read bundle: %v", err)
	}
	parsedKeys := make([]*evidence.VerificationKey, 0, len(publicKeyPaths))
	for _, keyPath := range publicKeyPaths {
		pub, readErr := os.ReadFile(keyPath)
		if readErr != nil {
			return usageError(stderr, "read public key %s: %v", keyPath, readErr)
		}
		key, parseErr := evidence.ParseVerificationKeyPEM(pub)
		if parseErr != nil {
			return usageError(stderr, "public key %s: %v", keyPath, parseErr)
		}
		parsedKeys = append(parsedKeys, key)
	}
	var revokedFileIDs []string
	if revokedKeysFile != "" {
		revokedFileIDs, err = loadRevokedKeysFile(revokedKeysFile)
		if err != nil {
			return usageError(stderr, "bundle verify: %v", err)
		}
	}
	revokedIDs, err := combineRevokedKeyIDs(revokedKeyFlagIDs, revokedFileIDs)
	if err != nil {
		return usageError(stderr, "bundle verify: %v", err)
	}
	bundle, verifiedKey, err := evidence.VerifyBundleJSONWithKeys(data, parsedKeys, revokedIDs)
	if err != nil {
		fmt.Fprintf(stderr, "proofgate bundle verify: FAILED: %v\n", err)
		return ExitError
	}
	artifactCheck, err := evidence.VerifyArtifactFiles(filepath.Dir(bundlePath), bundle.Artifacts)
	if err != nil {
		fmt.Fprintf(stderr, "proofgate bundle verify: FAILED: %v\n", err)
		return ExitError
	}
	if len(artifactCheck.Missing) > 0 && !allowMissingArtifacts {
		fmt.Fprintf(stderr, "proofgate bundle verify: FAILED: %d artifact file(s) declared in the bundle are missing beside %s: %s (pass --allow-missing-artifacts to verify only the files that are present)\n",
			len(artifactCheck.Missing), bundlePath, strings.Join(artifactCheck.Missing, ", "))
		return ExitError
	}

	fmt.Fprintf(stdout, "Bundle: %s\nVerdict: %s\nBundle ID: %s\n", bundlePath, bundle.Verdict, bundle.BundleID)
	if len(parsedKeys) > 0 {
		keyID := bundle.Signature.KeyID
		if verifiedKey != nil {
			keyID = verifiedKey.KeyID()
		}
		fmt.Fprintf(stdout, "Consistency: schema valid, bundle_id matches contents\nSignature: VERIFIED (%s, key id %s)\n", displaySignatureScheme(bundle.Signature.Scheme), keyID)
	} else if bundle.Signature != nil {
		fmt.Fprintln(stdout, "Consistency: schema valid, bundle_id matches contents")
		fmt.Fprintf(stderr, "WARNING: this bundle carries a signature (%s), but no --public-key was supplied; the signature was NOT verified.\n", displaySignatureScheme(bundle.Signature.Scheme))
	} else {
		fmt.Fprintln(stdout, "Consistency: schema valid, bundle_id matches contents")
		fmt.Fprintln(stdout, "Signature: none (unsigned bundle)")
	}
	fmt.Fprintf(stdout, "Artifacts: %d of %d file(s) match the bundle's SHA-256 and size\n", len(artifactCheck.Verified), len(bundle.Artifacts))
	if len(artifactCheck.Missing) > 0 {
		fmt.Fprintf(stderr, "WARNING: %d artifact file(s) are missing and were NOT checked: %s\n", len(artifactCheck.Missing), strings.Join(artifactCheck.Missing, ", "))
	}
	return ExitOK
}

// displaySignatureScheme returns a human-readable label for a bundle's
// signature scheme. Unknown or reserved schema values are shown verbatim.
func displaySignatureScheme(scheme string) string {
	switch scheme {
	case model.SignatureEd25519:
		return "Ed25519"
	case model.SignatureHybridEd25519MLDSA65:
		return "hybrid Ed25519 + ML-DSA-65"
	default:
		return scheme
	}
}
