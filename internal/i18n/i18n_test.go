package i18n

import (
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// str is a Go or template string literal.
const str = `("(?:[^"\\]|\\.)*")`

// Where messages are found. Each pattern's string groups are messages.
var (
	templateMsgs = []*regexp.Regexp{
		regexp.MustCompile(`[{(]\s*t\s+` + str),
		regexp.MustCompile(`[{(]\s*th\s+` + str),
		regexp.MustCompile(`[{(]\s*n\s+(?:\([^)]*\)|[^\s"]+)\s+` + str + `\s+` + str),
	}
	goMsgs = []*regexp.Regexp{
		regexp.MustCompile(`i18n\.(?:M|Msg|Errorf)\(` + str),
		regexp.MustCompile(`\.T\(` + str),
		regexp.MustCompile(`\.N\((?:[^,()]|\((?:[^()]|\([^()]*\))*\))+,\s*` + str + `,\s*` + str),
		regexp.MustCompile(`&i18n\.Error\{Msg: ` + str),
		regexp.MustCompile(`\brefuse\([^,]+,\s*` + str),
		regexp.MustCompile(`\bodd\(` + str),
	}
)

// usedMessages collects the messages the program uses.
func usedMessages(t *testing.T) map[string][]string {
	t.Helper()
	used := map[string][]string{}
	add := func(path string, data []byte, patterns []*regexp.Regexp) {
		for _, re := range patterns {
			for _, m := range re.FindAllSubmatch(data, -1) {
				for _, g := range m[1:] {
					msg, err := strconv.Unquote(string(g))
					if err != nil {
						t.Fatalf("%s: %s: %v", path, g, err)
					}
					if !slices.Contains(used[msg], path) {
						used[msg] = append(used[msg], path)
					}
				}
			}
		}
	}
	walk := func(root, ext string, patterns []*regexp.Regexp) {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ext) || strings.HasSuffix(path, "_test.go") {
				return err
			}
			data, err := os.ReadFile(path)
			if err == nil {
				add(path, data, patterns)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	walk("../../web/templates", ".html", templateMsgs)
	walk("../../internal", ".go", goMsgs)
	walk("../../cmd", ".go", goMsgs)
	return used
}

var (
	verbPattern = regexp.MustCompile(`%[-+# 0]*[0-9]*(?:\.[0-9]+)?[a-zA-Z%]`)
	tagPattern  = regexp.MustCompile(`</?(?:a|b|code|span|strong)\b[^>]*>`) // HTML, not <file>
)

func sorted(list []string) []string {
	sort.Strings(list)
	return list
}

// TestCatalog checks the German catalog against the messages in use.
func TestCatalog(t *testing.T) {
	used := usedMessages(t)
	if len(used) < 300 {
		t.Fatalf("found only %d messages: are the patterns still right?", len(used))
	}
	var missing []string
	for msg := range used {
		if _, ok := de[msg]; !ok {
			missing = append(missing, strconv.Quote(msg)+": "+strconv.Quote("")+", // "+strings.Join(used[msg], " "))
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("%d messages have no German translation:\n%s", len(missing), strings.Join(missing, "\n"))
	}
	var unused []string
	for msg, tr := range de {
		if _, ok := used[msg]; !ok {
			unused = append(unused, strconv.Quote(msg))
		}
		if strings.TrimSpace(tr) == "" {
			t.Errorf("empty translation of %q", msg)
		}
		// Verbs in order: fmt arguments are positional.
		if a, b := verbPattern.FindAllString(msg, -1), verbPattern.FindAllString(tr, -1); !slices.Equal(a, b) {
			t.Errorf("verbs differ:\n  %q %v\n  %q %v", msg, a, tr, b)
		}
		// Tags as a set: a translation may move them, not change them.
		if a, b := sorted(tagPattern.FindAllString(msg, -1)), sorted(tagPattern.FindAllString(tr, -1)); !slices.Equal(a, b) {
			t.Errorf("tags differ:\n  %q\n  %q", msg, tr)
		}
	}
	if len(unused) > 0 {
		sort.Strings(unused)
		t.Errorf("%d translations are no longer used:\n%s", len(unused), strings.Join(unused, "\n"))
	}
}

func TestTranslate(t *testing.T) {
	de["test %d item"] = "Test %d Eintrag"
	de["test %d items"] = "Test %d Einträge"
	de["inner"] = "innen"
	de["outer %v: %s"] = "außen %v: %s"
	defer func() {
		for _, k := range []string{"test %d item", "test %d items", "inner", "outer %v: %s"} {
			delete(de, k)
		}
	}()
	if got := DE.N(1, "test %d item", "test %d items"); got != "Test 1 Eintrag" {
		t.Errorf("N(1) = %q", got)
	}
	if got := DE.N(3, "test %d item", "test %d items"); got != "Test 3 Einträge" {
		t.Errorf("N(3) = %q", got)
	}
	if got := EN.N(3, "test %d item", "test %d items"); got != "test 3 items" {
		t.Errorf("EN N(3) = %q", got)
	}
	if got := DE.T("not in the catalog %s", "x"); got != "not in the catalog x" {
		t.Errorf("missing message = %q", got)
	}
	if got := DE.T("100% sure"); got != "100% sure" {
		t.Errorf("message without arguments is formatted: %q", got)
	}
	base := errors.New("base")
	err := &Error{Msg: "outer %v: %s", Args: []any{Errorf("inner"), "x"}, Wrap: base}
	if got := DE.Err(err); got != "außen innen: x" {
		t.Errorf("DE.Err = %q", got)
	}
	if got := err.Error(); got != "outer inner: x" {
		t.Errorf("Error = %q", got)
	}
	if !errors.Is(err, base) {
		t.Error("Wrap is not unwrapped")
	}
	if got := DE.Err(fmt.Errorf("plain")); got != "plain" {
		t.Errorf("plain error = %q", got)
	}
	if got := DE.Err(fmt.Errorf("wrapped: %w", Errorf("inner"))); got != "wrapped: inner" {
		t.Errorf("wrapped error = %q", got)
	}
}

func TestFromAcceptLanguage(t *testing.T) {
	for header, want := range map[string]Lang{
		"":                                    EN,
		"de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7": DE,
		"en-US,en;q=0.9,de;q=0.8":             EN,
		"fr-FR,fr;q=0.9":                      EN,
		"fr-FR,fr;q=0.9,de;q=0.5":             DE,
		"de;q=0, en":                          EN,
		"DE-at":                               DE,
		"de;q=bad,en;q=0.1":                   EN,
	} {
		if got := FromAcceptLanguage(header); got != want {
			t.Errorf("%q: %s, want %s", header, got, want)
		}
	}
}

func TestFuncsEscapeArguments(t *testing.T) {
	th := EN.Funcs()["th"].(func(string, ...any) template.HTML)
	if got := th("<b>%s</b>", "<script>"); got != "<b>&lt;script&gt;</b>" {
		t.Errorf("th = %q", got)
	}
}

func TestDates(t *testing.T) {
	at := time.Date(2026, 12, 5, 9, 7, 3, 0, time.Local)
	for _, c := range []struct{ got, want string }{
		{EN.Date(at), "2026-12-05"},
		{DE.Date(at), "05.12.2026"},
		{EN.DateTime(at), "2026-12-05 09:07"},
		{DE.DateTime(at), "05.12.2026 09:07"},
		{DE.DateTimeSec(at), "05.12.2026 09:07:03"},
	} {
		if c.got != c.want {
			t.Errorf("%q, want %q", c.got, c.want)
		}
	}
}
