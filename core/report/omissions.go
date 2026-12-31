package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
)

// FileOmissions is the discovery ledger as published in scan reports.
type FileOmissions []FileOmission

// FileOmission accounts for paths left out by a single source.
type FileOmission struct {
	Source      string   `json:"source"`
	Reason      string   `json:"reason,omitempty"`
	Git         bool     `json:"git,omitempty"`
	Files       int      `json:"files"`
	Folders     []string `json:"folders,omitempty"`
	MoreFolders int      `json:"more_folders,omitempty"`
}

// FileOmissionsFrom limits folder names across the whole report. Discovery
// supplies sorted sources and folders. Give the project's scan settings the
// budget first so routine Git ignores cannot crowd them out.
func FileOmissionsFrom(omitted []discovery.Omission) FileOmissions {
	var out FileOmissions
	remaining := 20
	for _, git := range []bool{false, true} {
		for _, o := range omitted {
			if o.Git != git {
				continue
			}
			n := min(remaining, len(o.Folders))
			out = append(out, FileOmission{
				Source: o.Source, Reason: o.Reason, Git: o.Git, Files: o.Files,
				Folders: slices.Clone(o.Folders[:n]), MoreFolders: len(o.Folders) - n,
			})
			remaining -= n
		}
	}
	return out
}

// DependenciesUnverifiedNotice is shared by the human-readable scan reports.
const DependenciesUnverifiedNotice = "Some declared dependencies were NOT checked."

// Notice qualifies the scan headline only when a scan setting left paths out.
func (oo FileOmissions) Notice() string {
	for _, o := range oo {
		if !o.Git {
			return "Some files were left out by scan settings."
		}
	}
	return ""
}

// Lines describes omissions by source in human-readable reports. Git's
// untracked files and folders take up one line regardless of source count.
func (oo FileOmissions) Lines() []string {
	var lines, git []string
	for _, o := range oo {
		detail := Visible(o.Source) + " (" + o.detail() + ")"
		if o.Git {
			git = append(git, detail)
		} else {
			lines = append(lines, "Left out by "+detail+".")
		}
	}
	if len(git) > 0 {
		lines = append(lines, "Git ignored untracked paths using "+strings.Join(git, ", ")+".")
	}
	return lines
}

func (o FileOmission) detail() string {
	var parts []string
	if o.Files == 1 {
		parts = append(parts, "1 file")
	} else if o.Files > 0 {
		parts = append(parts, fmt.Sprintf("%d files", o.Files))
	}
	var folders []string
	for _, folder := range o.Folders {
		folders = append(folders, Visible(folder)+"/")
	}
	switch {
	case len(folders) > 0 && o.MoreFolders > 0:
		parts = append(parts, fmt.Sprintf("folders %s and %d more", strings.Join(folders, ", "), o.MoreFolders))
	case len(folders) > 1:
		parts = append(parts, "folders "+strings.Join(folders, ", "))
	case len(folders) == 1:
		parts = append(parts, "folder "+folders[0])
	case o.MoreFolders > 0:
		parts = append(parts, fmt.Sprintf("and %d more folders", o.MoreFolders))
	}
	if o.Reason != "" && len(parts) > 0 {
		parts[len(parts)-1] += " " + Visible(o.Reason)
	}
	return strings.Join(parts, ", ")
}
