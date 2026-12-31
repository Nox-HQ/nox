package discovery

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWalkerNoxignoreDirectoryNegationMatchesGit(t *testing.T) {
	for _, tt := range []struct {
		name, patterns string
	}{
		{"python at every depth", "*\n!*/\n!*.py\n"},
		{"directories only", "*\n!*/\n"},
		{"reopen one directory", "web/\n!web/\n"},
		{"reopen and keep file exclusions", "*.txt\nweb/\n!/web/\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".git", "xdg"))
			cmd := exec.Command("git", "-C", root, "init", "--quiet", "--template=")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git init: %v\n%s", err, out)
			}
			mustWrite(t, filepath.Join(root, ".noxignore"), tt.patterns)
			paths := []string{
				"main.py", "notes.txt", "web/a.py", "web/a.txt", "web/lib/b.py", "web/lib/b.txt", "web/views.py/notes.txt",
			}
			for _, path := range paths {
				mustWrite(t, filepath.Join(root, path), "x = 1")
			}
			w := NewWalker(root)
			walked := walkedPaths(t, w)
			mustWrite(t, filepath.Join(root, ".gitignore"), tt.patterns)
			for _, path := range append(paths, "web", "web/lib", "web/views.py") {
				cmd := exec.Command("git", "-C", root, "check-ignore", "--no-index", "--quiet", "--", path)
				err := cmd.Run()
				var exitErr *exec.ExitError
				if err != nil && (!errors.As(err, &exitErr) || exitErr.ExitCode() != 1) {
					t.Fatalf("git check-ignore %s: %v", path, err)
				}
				wantIgnored := err == nil
				if got := w.Ignores(path); got != wantIgnored {
					t.Errorf("Ignores(%s) = %v, Git ignores = %v", path, got, wantIgnored)
				}
				if slices.Contains(paths, path) && walked[path] == wantIgnored {
					t.Errorf("Walk included %s = %v, Git ignores = %v", path, walked[path], wantIgnored)
				}
			}
		})
	}
}

func TestWalkerNoxignoreDirectoryNegationKeepsGitignoredFilesOut(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, ".gitignore"), "web/\n")
	mustWrite(t, filepath.Join(root, ".noxignore"), "!*/\n!*.py\n")
	paths := []string{"web/a.py", "web/a.txt", "web/lib/b.py", "web/lib/b.txt", "web/views.py/notes.txt"}
	for _, path := range paths {
		mustWrite(t, filepath.Join(root, path), "x = 1")
	}
	w := NewWalker(root)
	walked := walkedPaths(t, w)
	for _, path := range paths {
		want := strings.HasSuffix(path, ".py")
		if walked[path] != want || w.Ignores(path) == want {
			t.Errorf("%s: walked = %v, ignored = %v, want walked = %v", path, walked[path], w.Ignores(path), want)
		}
	}
}

func TestWalkerNoxignoreNegation(t *testing.T) {
	for _, pattern := range []string{"web", "web/", "/web", "**/web", "web/**"} {
		t.Run(pattern, func(t *testing.T) {
			root := t.TempDir()
			mustWrite(t, filepath.Join(root, ".gitignore"), "git-only/\nrescue/\n")
			mustWrite(t, filepath.Join(root, ".noxignore"), pattern+"\ndata/\n!web/keep.py\n!rescue/keep.py\n")
			paths := map[string]bool{
				"git-only/tracked.py": true, "git-only/untracked.py": false,
				"web/keep.py": true, "web/drop.py": false, "web/nested/drop.py": false,
				"data/drop.py": false, "src/main.py": true, "rescue/keep.py": true, "rescue/drop.py": false,
			}
			for path := range paths {
				mustWrite(t, filepath.Join(root, path), "x = 1")
			}
			for _, tracked := range []bool{false, true} {
				w := NewWalker(root)
				if tracked {
					w.TrackedPaths = map[string]bool{
						"git-only/tracked.py": true, "web/drop.py": true, "data/drop.py": true,
					}
				}
				artifacts, omitted, err := w.WalkWithOmissions()
				if err != nil {
					t.Fatal(err)
				}
				walked := map[string]bool{}
				for _, art := range artifacts {
					walked[art.Path] = true
				}
				want := []string{"data", "web/nested"}
				var noxOmission *Omission
				for _, record := range omitted {
					if record.Source == ".noxignore" {
						noxOmission = &record
						break
					}
				}
				if noxOmission == nil || !slices.Equal(noxOmission.Folders, want) || noxOmission.Files != 1 {
					t.Errorf("tracked=%v noxignore omissions %+v, want folders %v and 1 file", tracked, noxOmission, want)
				}
				for path, ignored := range map[string]bool{"web": false, "web/nested": true, "data": true, "rescue": false} {
					if got := w.Ignores(path); got != ignored {
						t.Errorf("tracked=%v Ignores(%s) = %v, want %v", tracked, path, got, ignored)
					}
				}
				for path, want := range paths {
					if path == "git-only/tracked.py" {
						want = tracked
					}
					if got := walked[path]; got != want {
						t.Errorf("tracked=%v Walk includes %s = %v, want %v", tracked, path, got, want)
					}
					if got := w.Ignores(path); got == walked[path] {
						t.Errorf("tracked=%v Ignores(%s) = %v, Walk included = %v", tracked, path, got, walked[path])
					}
				}
			}
		})
	}
}

func TestWalkerNoxignoreRestoresGitignoredFile(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, ".gitignore"), ".env\n")
	mustWrite(t, filepath.Join(root, ".noxignore"), "!.env\n")
	mustWrite(t, filepath.Join(root, ".env"), "")
	w := NewWalker(root)
	if got := walkedPaths(t, w); !got[".env"] || w.Ignores(".env") {
		t.Errorf("!.env did not restore the untracked file: %v", got)
	}
}

func TestWalkerOmissionsAttributeGitSettings(t *testing.T) {
	root := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	mustWrite(t, filepath.Join(xdg, "git", "ignore"), "user.py\n")
	mustWrite(t, filepath.Join(root, ".git", "info", "exclude"), "repo.py\n")
	mustWrite(t, filepath.Join(root, "user.py"), "x = 1")
	mustWrite(t, filepath.Join(root, "repo.py"), "x = 1")
	w := NewWalker(root)
	_, omitted, err := w.WalkWithOmissions()
	if err != nil {
		t.Fatal(err)
	}
	if len(omitted) != 1 || omitted[0].Source != "git's own ignore settings" || !omitted[0].Git || omitted[0].Files != 2 {
		t.Errorf("Git settings omissions = %+v", omitted)
	}
}

// An exception that could match anywhere opens excluded folders. It must not
// open a second copy of the tree, nor end the walk at a folder it cannot read.
func TestExceptionDoesNotOpenEverything(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		abs := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".gitignore", ".claude/\n")
	write(".noxignore", "data/\n!*.py\n!*/\n")
	write("main.py", "x = 1\n")
	write(".claude/tool.py", "x = 1\n")
	write(".claude/worktrees/a/.git", "gitdir: "+filepath.Join(root, ".git", "worktrees", "a")+"\n")
	write(".claude/worktrees/a/main.py", "x = 1\n")
	write("data/keep.py", "x = 1\n")
	write("data/db/file", "x\n")

	paths := func() []string {
		t.Helper()
		artifacts, err := NewWalker(root).Walk()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range artifacts {
			if strings.HasSuffix(a.Path, ".py") {
				out = append(out, a.Path)
			}
		}
		return out
	}
	if got, want := paths(), []string{".claude/tool.py", "data/keep.py", "main.py"}; !slices.Equal(got, want) {
		t.Errorf("walked %v, want %v", got, want)
	}

	write(".noxignore", "data/\n!*.py\n")
	db := filepath.Join(root, "data", "db")
	if err := os.Chmod(db, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(db, 0o755) })
	if _, err := os.ReadDir(db); !errors.Is(err, os.ErrPermission) {
		t.Skip("this system reads every folder")
	}
	if got, want := paths(), []string{".claude/tool.py", "data/keep.py", "main.py"}; !slices.Equal(got, want) {
		t.Errorf("walked %v, want %v", got, want)
	}
}
