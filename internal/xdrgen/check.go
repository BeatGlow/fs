package xdrgen

import (
	"fmt"
	"math"
	"math/big"
	"strings"
)

// builtinAliases are the C-style names that RFC 4506 specifications use
// without defining them.
var builtinAliases = map[string]Kind{
	"int32_t":  KindInt,
	"uint32_t": KindUint,
	"int64_t":  KindHyper,
	"uint64_t": KindUhyper,
}

// builtinConsts are RPC constants that NFS specifications use as case labels
// without defining them (RFC 5531 section 8.1 and RFC 2203). They are emitted
// only when a union label refers to one and the specification does not define it.
var builtinConsts = []Const{
	{Name: "AUTH_NONE", Value: Value{Text: "0"}},
	{Name: "AUTH_SYS", Value: Value{Text: "1"}},
	{Name: "RPCSEC_GSS", Value: Value{Text: "6"}},
}

type enumMember struct {
	enum *Enum
	val  EnumValue
}

// model is a spec with lookup tables, built by newModel.
type model struct {
	spec    *Spec
	defs    map[string]Def
	consts  map[string]*Const
	members map[string]enumMember
	extra   []*Const // predefined constants referenced by the spec
}

func newModel(spec *Spec) (*model, error) {
	m := &model{
		spec:    spec,
		defs:    map[string]Def{},
		consts:  map[string]*Const{},
		members: map[string]enumMember{},
	}
	if err := spec.checkDuplicates(); err != nil {
		return nil, err
	}
	for _, c := range spec.Consts {
		m.consts[c.Name] = c
	}
	for _, d := range spec.Defs {
		m.defs[d.DefName()] = d
		if e, ok := d.(*Enum); ok {
			for _, v := range e.Values {
				m.members[v.Name] = enumMember{e, v}
			}
		}
	}
	m.addBuiltinConsts()
	m.normalize()
	return m, nil
}

func (m *model) addBuiltinConsts() {
	for _, def := range m.spec.Defs {
		u, ok := def.(*Union)
		if !ok {
			continue
		}
		for _, a := range u.Arms {
			for _, l := range a.Labels {
				if _, ok := m.consts[l.Text]; ok {
					continue
				}
				if _, ok := m.members[l.Text]; ok {
					continue
				}
				for i := range builtinConsts {
					if builtinConsts[i].Name == l.Text {
						c := builtinConsts[i]
						m.consts[c.Name] = &c
						m.extra = append(m.extra, &c)
					}
				}
			}
		}
	}
}

// normalize rewrites references to the builtin aliases into builtin kinds.
func (m *model) normalize() {
	fix := func(d *Decl) {
		if d.Kind != KindNamed {
			return
		}
		if _, defined := m.defs[d.Type]; defined {
			return
		}
		if k, ok := builtinAliases[d.Type]; ok {
			d.Kind, d.Type = k, ""
		}
	}
	for _, def := range m.spec.Defs {
		switch d := def.(type) {
		case *Typedef:
			fix(&d.Decl)
		case *Struct:
			for i := range d.Fields {
				fix(&d.Fields[i])
			}
		case *Union:
			fix(&d.Disc)
			for i := range d.Arms {
				if d.Arms[i].Decl != nil {
					fix(d.Arms[i].Decl)
				}
			}
		}
	}
}

func (m *model) eval(v Value) (*big.Int, error) {
	return m.evalDepth(v, 0)
}

func (m *model) evalDepth(v Value, depth int) (*big.Int, error) {
	if n, ok := new(big.Int).SetString(v.Text, 0); ok {
		return n, nil
	}
	if depth > 16 {
		return nil, fmt.Errorf("%q: reference chain too deep", v.Text)
	}
	if c, ok := m.consts[v.Text]; ok {
		return m.evalDepth(c.Value, depth+1)
	}
	if mem, ok := m.members[v.Text]; ok {
		return m.evalDepth(mem.val.Value, depth+1)
	}
	return nil, fmt.Errorf("undefined constant %q", v.Text)
}

func (m *model) errAt(file string, line int, format string, args ...any) error {
	return &Error{File: file, Line: line, Msg: fmt.Sprintf(format, args...)}
}

// check validates references, sizes, enum values and union labels.
func (m *model) check() error {
	for _, c := range m.spec.Consts {
		if _, err := m.eval(c.Value); err != nil {
			return m.errAt(c.File, c.Line, "%v", err)
		}
	}
	for _, def := range m.spec.Defs {
		file := def.DefFile()
		var err error
		switch d := def.(type) {
		case *Typedef:
			err = m.checkDecl(file, &d.Decl)
		case *Enum:
			err = m.checkEnum(d)
		case *Struct:
			for i := range d.Fields {
				if err = m.checkDecl(file, &d.Fields[i]); err != nil {
					break
				}
			}
		case *Union:
			err = m.checkUnion(d)
		}
		if err != nil {
			return err
		}
	}
	if err := m.checkCycles(); err != nil {
		return err
	}
	return m.checkPrograms()
}

func (m *model) checkDecl(file string, d *Decl) error {
	switch d.Kind {
	case KindFloat:
		return m.errAt(file, d.Line, "%s: floating-point types are not supported", d.Type)
	case KindNamed:
		if _, ok := m.defs[d.Type]; !ok {
			return m.errAt(file, d.Line, "undefined type %q", d.Type)
		}
	}
	if d.Size.Text != "" {
		n, err := m.eval(d.Size)
		if err != nil {
			return m.errAt(file, d.Size.Line, "%s: %v", d.Name, err)
		}
		if n.Sign() < 0 || !n.IsInt64() || n.Int64() > math.MaxInt32 {
			return m.errAt(file, d.Size.Line, "%s: size %s out of range", d.Name, n)
		}
	}
	return nil
}

func (m *model) checkEnum(e *Enum) error {
	for _, v := range e.Values {
		n, err := m.eval(v.Value)
		if err != nil {
			return m.errAt(e.File, v.Line, "enum %s: %v", e.Name, err)
		}
		if !n.IsInt64() || n.Int64() < math.MinInt32 || n.Int64() > math.MaxInt32 {
			return m.errAt(e.File, v.Line, "enum %s: value of %s out of int32 range", e.Name, v.Name)
		}
	}
	return nil
}

// scalar describes the wire form of a discriminant type.
type scalar struct {
	kind Kind // KindInt, KindUint or KindBool
	enum *Enum
}

// discScalar resolves a union discriminant to its wire scalar.
func (m *model) discScalar(d Decl) (scalar, bool) {
	for depth := 0; depth < 32; depth++ {
		switch d.Kind {
		case KindInt, KindUint, KindBool:
			return scalar{kind: d.Kind}, true
		case KindNamed:
			switch t := m.defs[d.Type].(type) {
			case *Enum:
				return scalar{kind: KindInt, enum: t}, true
			case *Typedef:
				if t.Decl.Mod != ModNone {
					return scalar{}, false
				}
				d = t.Decl
				continue
			}
		}
		return scalar{}, false
	}
	return scalar{}, false
}

func (m *model) checkUnion(u *Union) error {
	if err := m.checkDecl(u.File, &u.Disc); err != nil {
		return err
	}
	sc, ok := m.discScalar(u.Disc)
	if !ok {
		return m.errAt(u.File, u.Disc.Line, "union %s: discriminant must be int, unsigned int, bool or an enum", u.Name)
	}
	seen := map[string]bool{}
	fields := map[string]bool{u.Disc.Name: true}
	defaults := 0
	for _, a := range u.Arms {
		if a.Default {
			defaults++
			if defaults > 1 {
				return m.errAt(u.File, a.Line, "union %s: more than one default arm", u.Name)
			}
		}
		for _, l := range a.Labels {
			key, err := m.labelKey(sc, l)
			if err != nil {
				return m.errAt(u.File, l.Line, "union %s: %v", u.Name, err)
			}
			if seen[key] {
				return m.errAt(u.File, l.Line, "union %s: duplicate case %s", u.Name, l.Text)
			}
			seen[key] = true
		}
		if a.Decl == nil {
			continue
		}
		if a.Decl.Mod == ModOptional {
			return m.errAt(u.File, a.Line, "union %s: optional arm %s is not supported", u.Name, a.Decl.Name)
		}
		if err := m.checkDecl(u.File, a.Decl); err != nil {
			return err
		}
		if fields[a.Decl.Name] {
			return m.errAt(u.File, a.Line, "union %s: duplicate arm name %s", u.Name, a.Decl.Name)
		}
		fields[a.Decl.Name] = true
	}
	return nil
}

// labelKey returns a canonical value for duplicate detection and checks that
// the label is valid for the discriminant.
func (m *model) labelKey(sc scalar, l Value) (string, error) {
	if sc.kind == KindBool {
		switch l.Text {
		case "TRUE", "1":
			return "1", nil
		case "FALSE", "0":
			return "0", nil
		}
		return "", fmt.Errorf("case %s is not TRUE or FALSE", l.Text)
	}
	n, err := m.eval(l)
	if err != nil {
		return "", err
	}
	if sc.kind == KindUint && (n.Sign() < 0 || !n.IsUint64() || n.Uint64() > math.MaxUint32) {
		return "", fmt.Errorf("case %s out of unsigned int range", l.Text)
	}
	if sc.kind == KindInt && (!n.IsInt64() || n.Int64() < math.MinInt32 || n.Int64() > math.MaxInt32) {
		return "", fmt.Errorf("case %s out of int range", l.Text)
	}
	return n.String(), nil
}

func (m *model) checkPrograms() error {
	for _, p := range m.spec.Programs {
		check := func(line int, v Value) error {
			n, err := m.eval(v)
			if err != nil {
				return m.errAt(p.File, line, "%v", err)
			}
			if n.Sign() < 0 || !n.IsUint64() || n.Uint64() > math.MaxUint32 {
				return m.errAt(p.File, line, "%s out of unsigned int range", v.Text)
			}
			return nil
		}
		if err := check(p.Line, p.Number); err != nil {
			return err
		}
		for _, v := range p.Versions {
			if err := check(v.Line, v.Number); err != nil {
				return err
			}
			for _, pr := range v.Procs {
				if err := check(pr.Line, pr.Number); err != nil {
					return err
				}
				decls := append([]Decl{pr.Result}, pr.Args...)
				for i := range decls {
					if decls[i].Kind == KindNamed {
						if _, ok := m.defs[decls[i].Type]; !ok {
							if _, ok := builtinAliases[decls[i].Type]; !ok {
								return m.errAt(p.File, pr.Line, "procedure %s: undefined type %q", pr.Name, decls[i].Type)
							}
						}
					}
				}
			}
		}
	}
	return nil
}

// checkCycles rejects types that contain themselves by value.
func (m *model) checkCycles() error {
	const (
		white = iota
		grey
		black
	)
	state := map[string]int{}
	var visit func(name string, path []string) error
	visit = func(name string, path []string) error {
		switch state[name] {
		case black:
			return nil
		case grey:
			def := m.defs[name]
			return m.errAt(def.DefFile(), def.DefLine(), "type %s contains itself: %s", name, strings.Join(append(path, name), " -> "))
		}
		state[name] = grey
		for _, ref := range m.valueRefs(m.defs[name]) {
			if _, ok := m.defs[ref]; !ok {
				continue
			}
			if err := visit(ref, append(path, name)); err != nil {
				return err
			}
		}
		state[name] = black
		return nil
	}
	for _, d := range m.spec.Defs {
		if err := visit(d.DefName(), nil); err != nil {
			return err
		}
	}
	return nil
}

// valueRefs lists the types a definition embeds by value (no pointer, slice
// or optional in between).
func (m *model) valueRefs(def Def) []string {
	var out []string
	add := func(d *Decl) {
		if d.Kind == KindNamed && (d.Mod == ModNone || d.Mod == ModFixed) {
			out = append(out, d.Type)
		}
	}
	switch d := def.(type) {
	case *Typedef:
		add(&d.Decl)
	case *Struct:
		for i := range d.Fields {
			add(&d.Fields[i])
		}
	case *Union:
		for _, a := range d.Arms {
			if a.Decl != nil {
				add(a.Decl)
			}
		}
	}
	return out
}
