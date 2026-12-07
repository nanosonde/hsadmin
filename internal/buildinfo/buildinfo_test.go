package buildinfo

import "testing"

func TestInfo(t *testing.T) {
	const id = "7a0b2518cb49fae8655e6226727e1b6523b74d65"
	for _, c := range []struct {
		in        Info
		text, url string
	}{
		{Info{"1.2.0", id, Release}, "1.2.0", commitURL + id},
		{Info{"20261226-7a0b251", id, PreRelease}, "pre-release, commit 7a0b251", commitURL + id},
		{Info{"x", id + "-dirty", Dev}, "development build, commit 7a0b251-dirty", ""},
		{Info{"dev", "unknown", Dev}, "development build", ""},
		{Info{}, "development build", ""},
	} {
		if got := c.in.String(); got != c.text {
			t.Errorf("%+v: %q, want %q", c.in, got, c.text)
		}
		if got := c.in.CommitURL(); got != c.url {
			t.Errorf("%+v: URL %q, want %q", c.in, got, c.url)
		}
	}
}
