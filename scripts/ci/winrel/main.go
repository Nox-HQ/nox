// Command winrel says whether a change can behave differently on Windows.
//
//	winrel BASE HEAD
//
// Exit 0: it can, and the first reason is printed. Exit 1: nothing found that
// can. Whatever it cannot tell counts as "can". scripts/ci/windows-relevant.sh
// builds and runs it.
package main

import (
	"errors"
	"fmt"
	"os"
)

const (
	exitRelevant = 0
	exitNot      = 1
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	reason, err := relevant(args)
	switch {
	case err != nil:
		fmt.Printf("windows-relevant: cannot tell: %v\n", err)
		return exitRelevant
	case reason != "":
		fmt.Printf("windows-relevant: %s\n", reason)
		return exitRelevant
	}
	fmt.Println("windows-relevant: nothing changed that can differ on Windows")
	return exitNot
}

// relevant returns why the change between the two revisions can differ on
// Windows, or "" when nothing does.
func relevant(args []string) (string, error) {
	if len(args) != 2 {
		return "", errors.New("usage: winrel BASE HEAD")
	}
	repo, err := open(args[0], args[1])
	if err != nil {
		return "", err
	}
	changes, err := repo.changes()
	if err != nil {
		return "", err
	}
	for _, c := range changes {
		reason, err := repo.judge(c)
		if err != nil {
			return "", fmt.Errorf("%s: %w", c.path, err)
		}
		if reason != "" {
			return reason, nil
		}
	}
	return "", nil
}
