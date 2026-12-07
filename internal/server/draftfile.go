package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/nanosonde/hsadmin/internal/atomicfile"
	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
)

// The draft of the structured editor is kept in policy-draft.json in the
// config directory, so quitting the program does not lose it. The file is
// written whenever the draft changes and removed when it is saved or
// discarded.

const draftFile = "policy-draft.json"

type savedDraft struct {
	Server   string        `json:"server"`
	Base     string        `json:"base"`
	BaseText string        `json:"baseText"`
	Text     string        `json:"text"`
	Changes  []savedChange `json:"changes"`
	Machine  string        `json:"machine,omitempty"`
}

// savedChange is a change description: an English message and its
// arguments, translated when shown.
type savedChange struct {
	Msg  string     `json:"msg"`
	Args []savedArg `json:"args,omitempty"`
}

// savedArg keeps an argument's type, so %d still gets an int.
type savedArg struct {
	S *string `json:"s,omitempty"`
	I *int    `json:"i,omitempty"`
}

func (s *Server) draftPath() string { return filepath.Join(s.configDir, draftFile) }

// storeDraft writes d to the draft file, or removes the file if d is nil.
func (s *Server) storeDraft(d *policyDraft) error {
	if d == nil {
		if err := os.Remove(s.draftPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	sd := savedDraft{Server: d.server, Base: d.base, BaseText: d.baseText, Text: d.text, Machine: d.machine}
	for _, c := range d.changes {
		sc := savedChange{Msg: c.Msg}
		for _, a := range c.Args {
			switch v := a.(type) {
			case int:
				sc.Args = append(sc.Args, savedArg{I: &v})
			case string:
				sc.Args = append(sc.Args, savedArg{S: &v})
			default:
				str := fmt.Sprint(v)
				sc.Args = append(sc.Args, savedArg{S: &str})
			}
		}
		sd.Changes = append(sd.Changes, sc)
	}
	data, err := json.MarshalIndent(sd, "", "  ")
	if err != nil {
		return err
	}
	// The policy describes the network: readable by the user only.
	return atomicfile.Write(s.draftPath(), data, 0o600)
}

// loadDraft reads the draft file; nil if there is none.
func (s *Server) loadDraft() (*policyDraft, error) {
	data, err := os.ReadFile(s.draftPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sd savedDraft
	if err := json.Unmarshal(data, &sd); err != nil {
		return nil, fmt.Errorf("%s: %w", draftFile, err)
	}
	if sd.Server == "" || len(sd.Changes) == 0 {
		return nil, fmt.Errorf("%s: incomplete", draftFile)
	}
	d := &policyDraft{server: sd.Server, base: sd.Base, baseText: sd.BaseText, text: sd.Text}
	if headscale.ValidID(sd.Machine) {
		d.machine = sd.Machine
	}
	for _, sc := range sd.Changes {
		args := make([]any, 0, len(sc.Args))
		for _, a := range sc.Args {
			switch {
			case a.I != nil:
				args = append(args, *a.I)
			case a.S != nil:
				args = append(args, *a.S)
			default:
				args = append(args, "")
			}
		}
		d.changes = append(d.changes, i18n.Msg(sc.Msg, args...))
	}
	return d, nil
}
