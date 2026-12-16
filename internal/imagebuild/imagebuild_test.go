package imagebuild

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testHex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const testDigest = "sha256:" + testHex64

func writeTestFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPlanSourcePrebuiltAndPull(t *testing.T) {
	repoRef := "ghcr.io/example/demo@" + testDigest

	plan, err := PlanSource(Request{Image: repoRef})
	if err != nil {
		t.Fatalf("PlanSource prebuilt: %v", err)
	}
	if plan.Kind != KindPrebuilt || plan.Pull || plan.Image.Pinned != repoRef || plan.IsBuild() {
		t.Fatalf("plan = %+v", plan)
	}

	localPlan, err := PlanSource(Request{Image: testDigest})
	if err != nil {
		t.Fatalf("PlanSource local ID: %v", err)
	}
	if localPlan.Kind != KindPrebuilt || localPlan.Image.Digest != testDigest {
		t.Fatalf("local plan = %+v", localPlan)
	}

	pullPlan, err := PlanSource(Request{Image: repoRef, Pull: true})
	if err != nil {
		t.Fatalf("PlanSource pull: %v", err)
	}
	if pullPlan.Kind != KindPull || !pullPlan.Pull || pullPlan.Image.Pinned != repoRef {
		t.Fatalf("pull plan = %+v", pullPlan)
	}

	if _, err := PlanSource(Request{Image: testDigest, Pull: true}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("pull of local image ID error = %v, want ErrInvalidSource", err)
	}
	if _, err := PlanSource(Request{Image: "demo:latest"}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("tag image error = %v, want ErrInvalidSource", err)
	}
	if _, err := PlanSource(Request{}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("empty source error = %v, want ErrInvalidSource", err)
	}
}

func TestPlanSourceDockerfile(t *testing.T) {
	dir := t.TempDir()
	dockerfile := writeTestFile(t, filepath.Join(dir, "Dockerfile"), "FROM scratch\n")
	contextDir := filepath.Join(dir, "context")
	if err := os.Mkdir(contextDir, 0o755); err != nil {
		t.Fatal(err)
	}

	plan, err := PlanSource(Request{Dockerfile: dockerfile})
	if err != nil {
		t.Fatalf("PlanSource: %v", err)
	}
	if plan.Kind != KindDockerfile || !plan.IsBuild() {
		t.Fatalf("plan kind = %q", plan.Kind)
	}
	if plan.Dockerfile != dockerfile || plan.ContextDir != filepath.Dir(dockerfile) {
		t.Fatalf("paths = dockerfile %q context %q", plan.Dockerfile, plan.ContextDir)
	}
	if plan.AllowBuildNetwork || !strings.Contains(plan.Description, "build network disabled") {
		t.Fatalf("plan = %+v", plan)
	}

	plan, err = PlanSource(Request{Dockerfile: dockerfile, BuildContext: contextDir, AllowBuildNetwork: true})
	if err != nil {
		t.Fatalf("PlanSource explicit context: %v", err)
	}
	if plan.ContextDir != contextDir || !plan.AllowBuildNetwork || !strings.Contains(plan.Description, "explicitly enabled") {
		t.Fatalf("plan = %+v", plan)
	}

	// Missing paths are I/O errors, not ErrInvalidSource.
	if _, err := PlanSource(Request{Dockerfile: filepath.Join(dir, "missing")}); err == nil || errors.Is(err, ErrInvalidSource) {
		t.Fatalf("missing dockerfile error = %v", err)
	}
	if _, err := PlanSource(Request{Dockerfile: dockerfile, BuildContext: filepath.Join(dir, "missing")}); err == nil || errors.Is(err, ErrInvalidSource) {
		t.Fatalf("missing context error = %v", err)
	}
	// Wrong kinds and invalid path text are invalid sources.
	if _, err := PlanSource(Request{Dockerfile: dir}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("directory as dockerfile error = %v", err)
	}
	if _, err := PlanSource(Request{Dockerfile: dockerfile, BuildContext: dockerfile}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("file as context error = %v", err)
	}
	if _, err := PlanSource(Request{Dockerfile: dockerfile + "\n"}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("newline path error = %v", err)
	}
}

func TestPlanSourceDockerfileRejectsCombinations(t *testing.T) {
	dir := t.TempDir()
	dockerfile := writeTestFile(t, filepath.Join(dir, "Dockerfile"), "FROM scratch\n")
	compose := writeTestFile(t, filepath.Join(dir, "compose.yml"), "services:\n  app:\n    image: ghcr.io/example/demo@"+testDigest+"\n")
	requests := map[string]Request{
		"dockerfile and compose": {Dockerfile: dockerfile, ComposeFile: compose},
		"image and dockerfile":   {Image: testDigest, Dockerfile: dockerfile},
		"pull and dockerfile":    {Pull: true, Dockerfile: dockerfile},
		"context without file":   {BuildContext: dir, ComposeFile: compose},
		"service without file":   {ComposeService: "app", Dockerfile: dockerfile},
	}
	for name, req := range requests {
		t.Run(name, func(t *testing.T) {
			if _, err := PlanSource(req); !errors.Is(err, ErrInvalidSource) {
				t.Fatalf("error = %v, want ErrInvalidSource", err)
			}
		})
	}
}

func TestPlanSourceComposeBuildAndImage(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	writeTestFile(t, filepath.Join(app, "Dockerfile"), "FROM scratch\n")
	writeTestFile(t, filepath.Join(app, "custom.Dockerfile"), "FROM scratch\n")
	composeDir := filepath.Join(root, "compose")
	composePath := writeTestFile(t, filepath.Join(composeDir, "compose.yml"), `
services:
  sandbox:
    image: ignored-for-build
    ports:
      - "8080:80"
    volumes:
      - /host:/container
    build: ../app
  other:
    image: ghcr.io/example/other@`+testDigest+`
`)

	plan, err := PlanSource(Request{ComposeFile: composePath, ComposeService: "sandbox"})
	if err != nil {
		t.Fatalf("PlanSource compose build: %v", err)
	}
	if plan.Kind != KindCompose || !plan.IsBuild() {
		t.Fatalf("plan = %+v", plan)
	}
	if plan.ContextDir != app || plan.Dockerfile != filepath.Join(app, "Dockerfile") || plan.Target != "" {
		t.Fatalf("plan paths = %+v", plan)
	}

	// Single-service selection with a build mapping and target.
	single := writeTestFile(t, filepath.Join(composeDir, "single.yml"), `
services:
  sandbox:
    build:
      context: ../app
      dockerfile: custom.Dockerfile
      target: builder
`)
	plan, err = PlanSource(Request{ComposeFile: single})
	if err != nil {
		t.Fatalf("PlanSource compose mapping: %v", err)
	}
	if plan.ContextDir != app || plan.Dockerfile != filepath.Join(app, "custom.Dockerfile") || plan.Target != "builder" {
		t.Fatalf("plan = %+v", plan)
	}

	// Image-only service must be digest-pinned.
	imageOnly := writeTestFile(t, filepath.Join(composeDir, "image.yml"), `
services:
  sandbox:
    image: ghcr.io/example/demo@`+testDigest+`
`)
	plan, err = PlanSource(Request{ComposeFile: imageOnly})
	if err != nil {
		t.Fatalf("PlanSource compose image: %v", err)
	}
	if plan.Kind != KindCompose || plan.IsBuild() || plan.Image.Pinned != "ghcr.io/example/demo@"+testDigest {
		t.Fatalf("plan = %+v", plan)
	}
	plan, err = PlanSource(Request{ComposeFile: composePath, ComposeService: "other"})
	if err != nil || plan.Image.Pinned != "ghcr.io/example/other@"+testDigest {
		t.Fatalf("plan = %+v err = %v", plan, err)
	}
}

func TestPlanSourceComposeRejectsUnsafeOrInvalidInputs(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	writeTestFile(t, filepath.Join(app, "Dockerfile"), "FROM scratch\n")
	composeDir := filepath.Join(root, "compose")
	if err := os.MkdirAll(composeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"tag image": `
services:
  app:
    image: ghcr.io/example/demo:latest
`,
		"multiple services without selection": `
services:
  a:
    build: ../app
  b:
    build: ../app
`,
		"missing service": `
services:
  a:
    build: ../app
`,
		"build args": `
services:
  app:
    build:
      context: ../app
      args:
        TOKEN: secret
`,
		"build secrets": `
services:
  app:
    build:
      context: ../app
      secrets: [mysecret]
`,
		"build ssh": `
services:
  app:
    build:
      context: ../app
      ssh: default
`,
		"build network": `
services:
  app:
    build:
      context: ../app
      network: host
`,
		"build privileged": `
services:
  app:
    build:
      context: ../app
      privileged: true
`,
		"duplicate build key": `
services:
  app:
    build:
      context: ../app
      context: ../app
`,
		"alias": `
x-build: &b ../app
services:
  app:
    build: *b
`,
		"no source": `
services:
  app:
    ports: ["80:80"]
`,
		"malformed yaml": "services: [\n",
		"empty file":     "",
		"multiple docs":  "services:\n  a:\n    image: ghcr.io/example/demo@" + testDigest + "\n---\nservices: {}\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeTestFile(t, filepath.Join(composeDir, "compose.yml"), content)
			req := Request{ComposeFile: path}
			if name == "multiple services without selection" || name == "missing service" {
				if name == "missing service" {
					req.ComposeService = "does-not-exist"
				}
			}
			if _, err := PlanSource(req); !errors.Is(err, ErrInvalidSource) {
				t.Fatalf("error = %v, want ErrInvalidSource", err)
			}
		})
	}

	if _, err := PlanSource(Request{ComposeFile: filepath.Join(root, "missing.yml")}); err == nil || errors.Is(err, ErrInvalidSource) {
		t.Fatalf("missing compose file error = %v", err)
	}
	// A malformed definition referencing a missing Dockerfile is an I/O error.
	missingDockerfile := writeTestFile(t, filepath.Join(composeDir, "missing-dockerfile.yml"), `
services:
  app:
    build:
      context: ../app
      dockerfile: NoSuchDockerfile
`)
	if _, err := PlanSource(Request{ComposeFile: missingDockerfile}); err == nil || errors.Is(err, ErrInvalidSource) {
		t.Fatalf("missing referenced Dockerfile error = %v, want plain I/O error", err)
	}
}

func TestPlanSourceDevcontainer(t *testing.T) {
	root := t.TempDir()
	devDir := filepath.Join(root, ".devcontainer")
	devFile := filepath.Join(devDir, "devcontainer.json")
	writeTestFile(t, filepath.Join(devDir, "Dockerfile"), "FROM scratch\n")
	writeTestFile(t, filepath.Join(root, "Dockerfile"), "FROM scratch\n")

	// JSONC comments, trailing commas, image digest and name.
	writeTestFile(t, devFile, `{
  // a comment
  "name": "demo",
  "image": "ghcr.io/example/demo@`+testDigest+`", /* block */
}`)
	plan, err := PlanSource(Request{Devcontainer: devFile})
	if err != nil {
		t.Fatalf("PlanSource devcontainer image: %v", err)
	}
	if plan.Kind != KindDevcontainer || plan.IsBuild() || plan.Image.Pinned != "ghcr.io/example/demo@"+testDigest {
		t.Fatalf("plan = %+v", plan)
	}
	// Directory resolution finds .devcontainer/devcontainer.json.
	if plan, err = PlanSource(Request{Devcontainer: root}); err != nil || plan.Image.Digest != testDigest {
		t.Fatalf("PlanSource devcontainer directory: plan=%+v err=%v", plan, err)
	}

	// Build with context ".." and dockerfile relative to devcontainer.json.
	writeTestFile(t, devFile, `{
  "build": {
    "dockerfile": "Dockerfile",
    "context": "..",
    "target": "test",
  },
}`)
	plan, err = PlanSource(Request{Devcontainer: devFile})
	if err != nil {
		t.Fatalf("PlanSource devcontainer build: %v", err)
	}
	if plan.Kind != KindDevcontainer || !plan.IsBuild() || plan.ContextDir != root || plan.Dockerfile != filepath.Join(devDir, "Dockerfile") || plan.Target != "test" {
		t.Fatalf("plan = %+v", plan)
	}
	// dockerComposeFile + service.
	writeTestFile(t, filepath.Join(root, "compose.yml"), `
services:
  dev:
    build:
      context: .
      dockerfile: Dockerfile
`)
	writeTestFile(t, devFile, `{
  "dockerComposeFile": "../compose.yml",
  "service": "dev"
}`)
	plan, err = PlanSource(Request{Devcontainer: devFile})
	if err != nil {
		t.Fatalf("PlanSource devcontainer compose: %v", err)
	}
	if !plan.IsBuild() || plan.ContextDir != root || plan.Dockerfile != filepath.Join(root, "Dockerfile") {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestPlanSourceDevcontainerRejectsUnsupportedAndInvalid(t *testing.T) {
	root := t.TempDir()
	devDir := filepath.Join(root, ".devcontainer")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(devDir, "Dockerfile"), "FROM scratch\n")
	devFile := filepath.Join(devDir, "devcontainer.json")
	writeTestFile(t, filepath.Join(root, "compose.yml"), "services:\n  dev:\n    image: ghcr.io/example/demo@"+testDigest+"\n")
	cases := map[string]string{
		"mutable image":           `{"image": "ghcr.io/example/demo:latest"}`,
		"features":                `{"image": "ghcr.io/example/demo@` + testDigest + `", "features": {"ghcr.io/devcontainers/features/go": {}}}`,
		"mounts":                  `{"image": "ghcr.io/example/demo@` + testDigest + `", "mounts": ["/host:/container"]}`,
		"runArgs":                 `{"image": "ghcr.io/example/demo@` + testDigest + `", "runArgs": ["--privileged"]}`,
		"postCreateCommand":       `{"image": "ghcr.io/example/demo@` + testDigest + `", "postCreateCommand": "curl evil"}`,
		"build args":              `{"build": {"dockerfile": "Dockerfile", "args": {"X": "Y"}}}`,
		"build cacheFrom":         `{"build": {"dockerfile": "Dockerfile", "cacheFrom": ["evil"]}}`,
		"image and build":         `{"image": "ghcr.io/example/demo@` + testDigest + `", "build": {"dockerfile": "Dockerfile"}}`,
		"service without file":    `{"image": "ghcr.io/example/demo@` + testDigest + `", "service": "dev"}`,
		"compose without service": `{"dockerComposeFile": "../compose.yml"}`,
		"compose array":           `{"dockerComposeFile": ["../compose.yml"], "service": "dev"}`,
		"no source":               `{"name": "empty"}`,
		"duplicate key":           `{"image": "ghcr.io/example/demo@` + testDigest + `", "image": "ghcr.io/example/demo@` + testDigest + `"}`,
		"invalid json":            `{"image": }`,
		"unterminated comment":    `{"image": "x" /*`,
		"trailing data":           `{"image": "ghcr.io/example/demo@` + testDigest + `"} {}`,
		"array top level":         `[]`,
		"null top level":          `null`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			writeTestFile(t, devFile, content)
			if _, err := PlanSource(Request{Devcontainer: devFile}); !errors.Is(err, ErrInvalidSource) {
				t.Fatalf("error = %v, want ErrInvalidSource", err)
			}
		})
	}
	if _, err := PlanSource(Request{Devcontainer: filepath.Join(root, "missing.json")}); err == nil || errors.Is(err, ErrInvalidSource) {
		t.Fatalf("missing devcontainer error = %v, want plain I/O error", err)
	}
	emptyDir := filepath.Join(root, "empty-dir")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := PlanSource(Request{Devcontainer: emptyDir}); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("empty devcontainer directory error = %v, want ErrInvalidSource", err)
	}
}

func TestStripJSONCPreservesStrings(t *testing.T) {
	in := `{
  "url": "https://example.invalid/a/*b*/c", // comment }
  "escaped": "quote \" // still string",
  "list": [1, 2,],
}`
	out, err := stripJSONC([]byte(in))
	if err != nil {
		t.Fatalf("stripJSONC: %v", err)
	}
	got := string(out)
	if !strings.Contains(got, `"https://example.invalid/a/*b*/c"`) {
		t.Fatalf("comment marker inside string was modified: %s", got)
	}
	if !strings.Contains(got, `"quote \" // still string"`) {
		t.Fatalf("escaped string was modified: %s", got)
	}
	if strings.Contains(got, "comment }") {
		t.Fatalf("line comment survived: %s", got)
	}
	if strings.Contains(got, "[1, 2,]") {
		t.Fatalf("trailing comma survived: %s", got)
	}
	if _, err := stripJSONC([]byte(`{"x": 1 /*`)); err == nil {
		t.Fatal("unterminated block comment should fail")
	}
}
