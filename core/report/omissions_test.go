package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/discovery"
)

func TestFileOmissionsCapAndEscape(t *testing.T) {
	var folders []string
	for i := range 21 {
		folders = append(folders, fmt.Sprintf("folder%02d\n\x1b", i))
	}
	got := FileOmissionsFrom([]discovery.Omission{
		{Source: ".gitignore", Git: true, Folders: []string{"cache"}},
		{Source: ".noxignore", Folders: folders},
	})
	if len(got[0].Folders) != 20 || got[0].MoreFolders != 1 || got[1].MoreFolders != 1 {
		t.Fatalf("folder budget = %+v", got)
	}
	lines := strings.Join(got.Lines(), "\n")
	if !strings.Contains(lines, `folder00\n\x1b/`) || !strings.Contains(lines, "and 1 more") ||
		strings.Count(lines, "\n") != 1 || strings.Contains(lines, "folder20") {
		t.Errorf("unexpected summary: %s", lines)
	}
}
