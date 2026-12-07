// Package i18n translates hsadmin's user interface into German.
//
// The English text is the message key (as with gettext): code and templates
// are written in English, and the German catalog (de.go) maps each English
// message to its translation. A message missing from the catalog shows in
// English. Messages may be fmt formats; their verbs must stay the same in
// the translation, and messages with HTML (used through the template
// function th) must keep their tags. TestCatalog checks both, and that every
// message the code uses is translated.
//
// German and English share the plural rule "one" (n == 1) and "other", so N
// takes the two forms directly.
package i18n

import (
	"errors"
	"fmt"
	"html/template"
	"strconv"
	"strings"
	"time"
)

// Lang is a supported user interface language.
type Lang string

const (
	DE Lang = "de"
	EN Lang = "en"
)

// Langs lists the supported languages.
var Langs = []Lang{DE, EN}

var catalogs = map[Lang]map[string]string{DE: de}

// Parse returns the language for a setting value, ok false if unsupported.
func Parse(s string) (Lang, bool) {
	switch Lang(s) {
	case DE, EN:
		return Lang(s), true
	}
	return "", false
}

// M marks a constant message for translation where it is defined and
// returns it unchanged; it is translated where it is shown (template
// function t, or Lang.T). TestCatalog finds messages through such calls.
func M(msg string) string { return msg }

// T translates msg and formats it with args, if any.
func (l Lang) T(msg string, args ...any) string {
	if tr, ok := catalogs[l][msg]; ok {
		msg = tr
	}
	if len(args) == 0 {
		return msg
	}
	return fmt.Sprintf(msg, args...)
}

// N chooses the singular or plural form for n and formats it with n
// followed by args. Both forms usually contain %d.
func (l Lang) N(n int, one, other string, args ...any) string {
	msg := other
	if n == 1 {
		msg = one
	}
	return l.T(msg, append([]any{n}, args...)...)
}

// Translatable is an error (or other value) that can give its text in a
// language. *Error is one.
type Translatable interface {
	In(Lang) string
}

// Err is the text of err in l: a Translatable error is translated, any
// other error is shown as it is.
func (l Lang) Err(err error) string {
	if err == nil {
		return ""
	}
	if e, ok := err.(Translatable); ok {
		return e.In(l)
	}
	return err.Error()
}

// Error is an error whose message can be translated. Its Error method gives
// English, In another language.
type Error struct {
	Msg  string
	Args []any
	Wrap error // returned by Unwrap; not part of the message
}

// Msg returns a message to be translated later, when the language it is
// shown in is known (see Error.In).
func Msg(msg string, args ...any) *Error { return &Error{Msg: msg, Args: args} }

// Errorf returns an *Error. Use %v, not %w: a wrapped error is not
// translated; set Wrap for errors.Is.
func Errorf(msg string, args ...any) error { return &Error{Msg: msg, Args: args} }

func (e *Error) Error() string { return EN.T(e.Msg, e.Args...) }

// In returns the message in l. Arguments that are Translatable are
// translated too.
func (e *Error) In(l Lang) string {
	args := make([]any, len(e.Args))
	for i, a := range e.Args {
		if inner, ok := a.(Translatable); ok {
			a = inner.In(l)
		}
		args[i] = a
	}
	return l.T(e.Msg, args...)
}

func (e *Error) Unwrap() error { return e.Wrap }

// As returns err's *Error, if it is one or wraps one.
func As(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

// FromAcceptLanguage picks the language the browser prefers among the
// supported ones; English if it names none of them.
func FromAcceptLanguage(header string) Lang {
	best, bestQ := EN, -1.0
	for _, part := range strings.Split(header, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				continue
			}
			q = f
		}
		base, _, _ := strings.Cut(strings.ToLower(tag), "-")
		l, ok := Parse(base)
		if ok && q > bestQ && q > 0 {
			best, bestQ = l, q
		}
	}
	return best
}

// Date formats t's day in local time: 2026-12-05 in English (ISO, as the
// rest of the tool's output), 05.12.2026 in German.
func (l Lang) Date(t time.Time) string {
	if l == DE {
		return t.Local().Format("02.01.2006")
	}
	return t.Local().Format("2006-01-02")
}

// DateTime formats t in local time to the minute.
func (l Lang) DateTime(t time.Time) string { return l.Date(t) + t.Local().Format(" 15:04") }

// DateTimeSec formats t in local time to the second.
func (l Lang) DateTimeSec(t time.Time) string { return l.Date(t) + t.Local().Format(" 15:04:05") }

// Funcs returns the template functions for l:
//
//	t  "msg" args…          translated text (escaped by html/template)
//	th "msg with <b>tags</b>" translated trusted HTML; args are escaped
//	n  count "one" "other"  plural, see N
//	lang                    the language code
func (l Lang) Funcs() template.FuncMap {
	return template.FuncMap{
		"t": l.T,
		"th": func(msg string, args ...any) template.HTML {
			esc := make([]any, len(args))
			for i, a := range args {
				esc[i] = template.HTMLEscapeString(fmt.Sprint(a))
			}
			// The catalog is part of the program; its messages are trusted.
			return template.HTML(l.T(msg, esc...)) // #nosec G203
		},
		"n":    l.N,
		"lang": func() string { return string(l) },
	}
}
