package cli

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"proofgate/internal/evidence"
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
	fs.StringVar(&outDir, "out", outDir, "output directory")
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
	absDir, err := filepath.Abs(outDir)
	if err != nil {
		return usageError(stderr, "keygen: resolve output directory: %v", err)
	}
	privatePath := filepath.Join(absDir, "ed25519-private.pem")
	publicPath := filepath.Join(absDir, "ed25519-public.pem")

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

	privatePEM, publicPEM, err := evidence.GenerateKeyPair()
	if err != nil {
		return usageError(stderr, "keygen: generate key pair: %v", err)
	}
	// O_EXCL ensures we never clobber an existing key, even if one appeared
	// between the stat check and the write.
	privateFile, err := os.OpenFile(privatePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return usageError(stderr, "keygen: create private key: %v", err)
	}
	if _, err := privateFile.Write(privatePEM); err != nil {
		privateFile.Close()
		_ = os.Remove(privatePath)
		return usageError(stderr, "keygen: write private key: %v", err)
	}
	if err := privateFile.Close(); err != nil {
		_ = os.Remove(privatePath)
		return usageError(stderr, "keygen: close private key: %v", err)
	}
	publicFile, err := os.OpenFile(publicPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		_ = os.Remove(privatePath)
		return usageError(stderr, "keygen: create public key: %v", err)
	}
	if _, err := publicFile.Write(publicPEM); err != nil {
		publicFile.Close()
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return usageError(stderr, "keygen: write public key: %v", err)
	}
	if err := publicFile.Close(); err != nil {
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return usageError(stderr, "keygen: close public key: %v", err)
	}
	pub, err := evidence.ParsePublicKeyPEM(publicPEM)
	if err != nil {
		return usageError(stderr, "keygen: internal error reading generated public key: %v", err)
	}

	fmt.Fprintf(stdout, "Generated Ed25519 key pair\n  private: %s\n  public:  %s\n  key id:  %s\n\nKeep the private key secret; never commit it. Share only the public key with verifiers.\n",
		privatePath, publicPath, evidence.PublicKeyID(pub))
	return ExitOK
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
	publicKeyPath := ""
	fs.StringVar(&bundlePath, "bundle", "", "path to bundle.json (required)")
	fs.StringVar(&publicKeyPath, "public-key", "", "Ed25519 public key PEM")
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
	data, err := os.ReadFile(bundlePath)
	if err != nil {
		return usageError(stderr, "read bundle: %v", err)
	}
	var pub []byte
	if publicKeyPath != "" {
		pub, err = os.ReadFile(publicKeyPath)
		if err != nil {
			return usageError(stderr, "read public key: %v", err)
		}
	}
	var parsedPub ed25519.PublicKey
	if publicKeyPath != "" {
		parsedPub, err = evidence.ParsePublicKeyPEM(pub)
		if err != nil {
			return usageError(stderr, "public key: %v", err)
		}
	}
	bundle, err := evidence.VerifyBundleJSON(data, parsedPub)
	if err != nil {
		fmt.Fprintf(stderr, "proofgate bundle verify: FAILED: %v\n", err)
		return ExitError
	}

	fmt.Fprintf(stdout, "Bundle: %s\nVerdict: %s\nBundle ID: %s\n", bundlePath, bundle.Verdict, bundle.BundleID)
	if parsedPub != nil {
		fmt.Fprintf(stdout, "Consistency: schema valid, bundle_id matches contents\nSignature: VERIFIED (Ed25519, key id %s)\n", bundle.Signature.KeyID)
	} else if bundle.Signature != nil {
		fmt.Fprintln(stdout, "Consistency: schema valid, bundle_id matches contents")
		fmt.Fprintln(stderr, "WARNING: this bundle carries an Ed25519 signature, but no --public-key was supplied; the signature was NOT verified.")
	} else {
		fmt.Fprintln(stdout, "Consistency: schema valid, bundle_id matches contents")
		fmt.Fprintln(stdout, "Signature: none (unsigned bundle)")
	}
	return ExitOK
}
