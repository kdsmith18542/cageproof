package compose

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeComposeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create compose directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write compose file: %v", err)
	}
}

func TestProjectNamePrecedence(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "Example Project")
	file := filepath.Join(directory, "compose.yaml")
	writeComposeFile(t, file, "name: file-project\nservices:\n  agent:\n    image: alpine\n")

	name, err := ProjectName(file, "")
	if err != nil || name != "file-project" {
		t.Fatalf("ProjectName(file) = (%q, %v), want file-project", name, err)
	}
	name, err = ProjectName(file, "environment-project")
	if err != nil || name != "environment-project" {
		t.Fatalf("ProjectName(file, env) = (%q, %v), want environment-project", name, err)
	}
}

func TestProjectNameDirectoryFallback(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "My_Project Name!")
	file := filepath.Join(directory, "compose.yaml")
	writeComposeFile(t, file, "services:\n  agent:\n    image: alpine\n")
	name, err := ProjectName(file, "")
	if err != nil || name != "my_projectname" {
		t.Fatalf("ProjectName(fallback) = (%q, %v), want my_projectname", name, err)
	}
}

func TestProjectNameRejectsInvalidInputs(t *testing.T) {
	directory := t.TempDir()
	file := filepath.Join(directory, "compose.yaml")
	writeComposeFile(t, file, "name: Bad Name\nservices: {}\n")
	unusableDirectory := filepath.Join(directory, "---", "compose.yaml")
	writeComposeFile(t, unusableDirectory, "services: {}\n")
	empty := filepath.Join(directory, "empty.yaml")
	writeComposeFile(t, empty, "")
	malformed := filepath.Join(directory, "malformed.yaml")
	writeComposeFile(t, malformed, "services: [\n")
	tests := []struct {
		name string
		path string
		env  string
		want string
	}{
		{"missing file", filepath.Join(directory, "missing.yaml"), "", "read compose file"},
		{"invalid project name in file", file, "", "is not valid"},
		{"invalid environment name", file, "Bad", "COMPOSE_PROJECT_NAME"},
		{"directory cannot normalize", unusableDirectory, "", "cannot derive"},
		{"empty file", empty, "", "compose file is empty"},
		{"malformed file", malformed, "", "parse compose file"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if name, err := ProjectName(test.path, test.env); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ProjectName() = (%q, %v), want error containing %q", name, err, test.want)
			}
		})
	}
}

func TestResolveService(t *testing.T) {
	directory := t.TempDir()
	file := filepath.Join(directory, "compose.yaml")
	writeComposeFile(t, file, "services:\n  agent:\n    image: alpine:3.22\n    command: [\"sleep\", \"3600\"]\n  buildonly:\n    build: .\n  nocommand:\n    image: alpine:3.22\n  stringcommand:\n    image: alpine:3.22\n    command: sleep 3600\n  emptycommand:\n    image: alpine:3.22\n    command: []\n")
	image, command, err := ResolveService(file, "agent")
	if err != nil || image != "alpine:3.22" || len(command) != 2 || command[0] != "sleep" || command[1] != "3600" {
		t.Fatalf("ResolveService(agent) = (%q, %v, %v)", image, command, err)
	}
	malformed := filepath.Join(directory, "malformed.yaml")
	writeComposeFile(t, malformed, "services: [\n")
	for name, test := range map[string]struct {
		path    string
		service string
		want    string
	}{
		"missing service": {file, "missing", `service "missing" not found`},
		"build only":      {file, "buildonly", "no image"},
		"missing command": {file, "nocommand", "command must be a list"},
		"string command":  {file, "stringcommand", "command must be a list"},
		"empty command":   {file, "emptycommand", "at least one argument"},
		"malformed file":  {malformed, "agent", "parse compose file"},
		"missing file":    {filepath.Join(directory, "gone.yaml"), "agent", "read compose file"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ResolveService(test.path, test.service); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ResolveService() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestValidProjectNameAndNormalize(t *testing.T) {
	for _, valid := range []string{"a", "0", "sandbox", "my-project_1"} {
		if !ValidProjectName(valid) {
			t.Errorf("ValidProjectName(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "Upper", "-leading", "_leading", "has space", "has.dot"} {
		if ValidProjectName(invalid) {
			t.Errorf("ValidProjectName(%q) = true, want false", invalid)
		}
	}
	for input, want := range map[string]string{
		"Example Project": "exampleproject",
		"---My_Project":   "my_project",
		"123":             "123",
		"---":             "",
	} {
		if got := NormalizeProjectName(input); got != want {
			t.Errorf("NormalizeProjectName(%q) = %q, want %q", input, got, want)
		}
	}
}
