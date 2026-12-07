// Package buildinfo describes the running build: a release shows its
// version, any other build the commit it was made from.
package buildinfo

import (
	"regexp"
	"strings"
)

// Channels a build can come from (release-build.sh sets them).
const (
	Release    = "release"
	PreRelease = "prerelease"
	Dev        = "dev"
)

const commitURL = "https://github.com/nanosonde/hsadmin/commit/"

var fullCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Info is what the build scripts set through -ldflags.
type Info struct {
	Version string
	// Commit is the full commit ID, with "-dirty" appended if the build had
	// uncommitted changes, or empty or "unknown".
	Commit  string
	Channel string
}

// IsRelease reports whether this is a release that is not a pre-release.
func (i Info) IsRelease() bool { return i.Channel == Release }

// IsPreRelease reports whether this is a published pre-release.
func (i Info) IsPreRelease() bool { return i.Channel == PreRelease }

// ShortCommit is the commit as GitHub abbreviates it, "" if unknown.
func (i Info) ShortCommit() string {
	id, dirty := strings.CutSuffix(i.Commit, "-dirty")
	if !fullCommit.MatchString(id) {
		return ""
	}
	if dirty {
		return id[:7] + "-dirty"
	}
	return id[:7]
}

// CommitURL is the commit's page on GitHub, "" if there is none.
func (i Info) CommitURL() string {
	if !fullCommit.MatchString(i.Commit) {
		return ""
	}
	return commitURL + i.Commit
}

// String is the text for the command line and the log, for example
// "1.2.0", "pre-release, commit 7a0b251" or "development build".
func (i Info) String() string {
	s := "development build"
	switch {
	case i.IsRelease():
		return i.Version
	case i.IsPreRelease():
		s = "pre-release"
	}
	if c := i.ShortCommit(); c != "" {
		s += ", commit " + c
	}
	return s
}
