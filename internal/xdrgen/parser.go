package xdrgen

import (
	"fmt"
	"math/big"
)

// Parse parses an RPCL specification. name is used in error messages.
// Parse checks syntax and duplicate definitions; reference checking happens
// in [Generate], so that definitions may be spread over several files (see
// [Merge]).
func Parse(name string, src []byte) (*Spec, error) {
	toks, err := lex(name, src)
	if err != nil {
		return nil, err
	}
	p := &parser{file: name, toks: toks}
	spec := &Spec{Name: name}
	for p.peek().kind != tokEOF {
		if err := p.definition(spec); err != nil {
			return nil, err
		}
	}
	if err := spec.checkDuplicates(); err != nil {
		return nil, err
	}
	return spec, nil
}

type parser struct {
	file string
	toks []token
	pos  int
}

func (p *parser) peek() token { return p.toks[p.pos] }

func (p *parser) next() token {
	t := p.toks[p.pos]
	if t.kind != tokEOF {
		p.pos++
	}
	return t
}

func (p *parser) errf(line int, format string, args ...any) error {
	return &Error{File: p.file, Line: line, Msg: fmt.Sprintf(format, args...)}
}

func describe(t token) string {
	if t.kind == tokEOF {
		return "end of file"
	}
	return fmt.Sprintf("%q", t.text)
}

func (p *parser) punct(s string) (token, error) {
	t := p.next()
	if t.kind != tokPunct || t.text != s {
		return t, p.errf(t.line, "expected %q, found %s", s, describe(t))
	}
	return t, nil
}

func (p *parser) isPunct(s string) bool {
	t := p.peek()
	return t.kind == tokPunct && t.text == s
}

func (p *parser) isKeyword(s string) bool {
	t := p.peek()
	return t.kind == tokIdent && t.text == s
}

func (p *parser) keyword(s string) error {
	t := p.next()
	if t.kind != tokIdent || t.text != s {
		return p.errf(t.line, "expected %q, found %s", s, describe(t))
	}
	return nil
}

var keywords = map[string]bool{
	"const": true, "typedef": true, "enum": true, "struct": true, "union": true,
	"switch": true, "case": true, "default": true, "void": true, "unsigned": true,
	"int": true, "long": true, "hyper": true, "bool": true, "opaque": true, "string": true,
	"float": true, "double": true, "quadruple": true, "program": true, "version": true,
}

func (p *parser) ident() (token, error) {
	t := p.next()
	if t.kind != tokIdent {
		return t, p.errf(t.line, "expected identifier, found %s", describe(t))
	}
	if keywords[t.text] {
		return t, p.errf(t.line, "unexpected keyword %q", t.text)
	}
	return t, nil
}

// value parses an integer literal or a constant name.
func (p *parser) value() (Value, error) {
	t := p.next()
	switch {
	case t.kind == tokNumber:
		if _, ok := new(big.Int).SetString(t.text, 0); !ok {
			return Value{}, p.errf(t.line, "invalid number %q", t.text)
		}
	case t.kind == tokIdent && !keywords[t.text]:
	default:
		return Value{}, p.errf(t.line, "expected number or constant name, found %s", describe(t))
	}
	return Value{Text: t.text, Line: t.line}, nil
}

func (p *parser) definition(spec *Spec) error {
	t := p.peek()
	if t.kind != tokIdent {
		return p.errf(t.line, "unexpected %s at top level", describe(t))
	}
	switch t.text {
	case "const":
		return p.constDef(spec)
	case "typedef":
		p.next()
		d, err := p.declaration(false)
		if err != nil {
			return err
		}
		if d.Kind == KindVoid {
			return p.errf(t.line, "typedef of void")
		}
		if _, err := p.punct(";"); err != nil {
			return err
		}
		spec.Defs = append(spec.Defs, &Typedef{Decl: *d, File: p.file})
	case "enum":
		return p.enumDef(spec)
	case "struct":
		return p.structDef(spec)
	case "union":
		return p.unionDef(spec)
	case "program":
		return p.programDef(spec)
	default:
		return p.errf(t.line, "unexpected %s at top level", describe(t))
	}
	return nil
}

func (p *parser) constDef(spec *Spec) error {
	p.next()
	name, err := p.ident()
	if err != nil {
		return err
	}
	if _, err := p.punct("="); err != nil {
		return err
	}
	t := p.next()
	if t.kind != tokNumber {
		return p.errf(t.line, "expected number, found %s", describe(t))
	}
	if _, ok := new(big.Int).SetString(t.text, 0); !ok {
		return p.errf(t.line, "invalid number %q", t.text)
	}
	if _, err := p.punct(";"); err != nil {
		return err
	}
	spec.Consts = append(spec.Consts, &Const{Name: name.text, Value: Value{t.text, t.line}, Line: name.line, File: p.file})
	return nil
}

func (p *parser) enumBody() ([]EnumValue, error) {
	if _, err := p.punct("{"); err != nil {
		return nil, err
	}
	var vals []EnumValue
	for {
		n, err := p.ident()
		if err != nil {
			return nil, err
		}
		if _, err := p.punct("="); err != nil {
			return nil, err
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		vals = append(vals, EnumValue{Name: n.text, Value: v, Line: n.line})
		if p.isPunct(",") {
			p.next()
			if p.isPunct("}") {
				break
			}
			continue
		}
		break
	}
	_, err := p.punct("}")
	return vals, err
}

func (p *parser) enumDef(spec *Spec) error {
	p.next()
	name, err := p.ident()
	if err != nil {
		return err
	}
	vals, err := p.enumBody()
	if err != nil {
		return err
	}
	if _, err := p.punct(";"); err != nil {
		return err
	}
	spec.Defs = append(spec.Defs, &Enum{Name: name.text, Values: vals, Line: name.line, File: p.file})
	return nil
}

func (p *parser) structDef(spec *Spec) error {
	p.next()
	name, err := p.ident()
	if err != nil {
		return err
	}
	if _, err := p.punct("{"); err != nil {
		return err
	}
	st := &Struct{Name: name.text, Line: name.line, File: p.file}
	for !p.isPunct("}") {
		d, err := p.declaration(false)
		if err != nil {
			return err
		}
		if d.Kind == KindVoid {
			return p.errf(d.Line, "void member in struct %s", st.Name)
		}
		if _, err := p.punct(";"); err != nil {
			return err
		}
		st.Fields = append(st.Fields, *d)
	}
	p.next()
	if _, err := p.punct(";"); err != nil {
		return err
	}
	spec.Defs = append(spec.Defs, st)
	return nil
}

func (p *parser) unionDef(spec *Spec) error {
	p.next()
	name, err := p.ident()
	if err != nil {
		return err
	}
	if err := p.keyword("switch"); err != nil {
		return err
	}
	if _, err := p.punct("("); err != nil {
		return err
	}
	disc, err := p.declaration(false)
	if err != nil {
		return err
	}
	if disc.Mod != ModNone || disc.Kind == KindVoid {
		return p.errf(disc.Line, "union %s: discriminant must be a plain scalar", name.text)
	}
	if _, err := p.punct(")"); err != nil {
		return err
	}
	if _, err := p.punct("{"); err != nil {
		return err
	}
	u := &Union{Name: name.text, Disc: *disc, Line: name.line, File: p.file}
	for !p.isPunct("}") {
		arm, err := p.unionArm()
		if err != nil {
			return err
		}
		u.Arms = append(u.Arms, *arm)
	}
	if len(u.Arms) == 0 {
		return p.errf(name.line, "union %s has no arms", u.Name)
	}
	p.next()
	if _, err := p.punct(";"); err != nil {
		return err
	}
	spec.Defs = append(spec.Defs, u)
	return nil
}

func (p *parser) unionArm() (*Arm, error) {
	arm := &Arm{Line: p.peek().line}
	for p.isKeyword("case") || p.isKeyword("default") {
		t := p.next()
		if t.text == "default" {
			arm.Default = true
		} else {
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			arm.Labels = append(arm.Labels, v)
		}
		if _, err := p.punct(":"); err != nil {
			return nil, err
		}
	}
	if len(arm.Labels) == 0 && !arm.Default {
		t := p.peek()
		return nil, p.errf(t.line, "expected \"case\" or \"default\", found %s", describe(t))
	}
	d, err := p.declaration(true)
	if err != nil {
		return nil, err
	}
	if _, err := p.punct(";"); err != nil {
		return nil, err
	}
	if d.Kind != KindVoid {
		arm.Decl = d
	}
	return arm, nil
}

// typeSpec parses a type specifier into d.
func (p *parser) typeSpec(d *Decl) error {
	t := p.next()
	d.Line = t.line
	if t.kind != tokIdent {
		return p.errf(t.line, "expected type, found %s", describe(t))
	}
	switch t.text {
	case "unsigned":
		switch {
		case p.isKeyword("int"), p.isKeyword("long"):
			p.next()
			d.Kind = KindUint
		case p.isKeyword("hyper"):
			p.next()
			d.Kind = KindUhyper
		default:
			d.Kind = KindUint
		}
	case "int", "long":
		d.Kind = KindInt
	case "hyper":
		d.Kind = KindHyper
	case "bool":
		d.Kind = KindBool
	case "float", "double", "quadruple":
		d.Kind = KindFloat
		d.Type = t.text
	case "opaque":
		d.Kind = KindOpaque
	case "string":
		d.Kind = KindString
	case "void":
		d.Kind = KindVoid
	case "enum", "struct", "union":
		n, err := p.ident()
		if err != nil {
			return err
		}
		if p.isPunct("{") {
			return p.errf(n.line, "inline %s definitions are not supported; define %s at top level", t.text, n.text)
		}
		d.Kind, d.Type = KindNamed, n.text
	default:
		if keywords[t.text] {
			return p.errf(t.line, "unexpected keyword %q", t.text)
		}
		d.Kind, d.Type = KindNamed, t.text
	}
	return nil
}

// declaration parses a declaration. allowVoid permits "void" without a name.
func (p *parser) declaration(allowVoid bool) (*Decl, error) {
	d := &Decl{}
	if err := p.typeSpec(d); err != nil {
		return nil, err
	}
	if d.Kind == KindVoid {
		if !allowVoid {
			return nil, p.errf(d.Line, "void is not allowed here")
		}
		return d, nil
	}
	if p.isPunct("*") {
		p.next()
		d.Mod = ModOptional
	}
	name, err := p.ident()
	if err != nil {
		return nil, err
	}
	d.Name = name.text
	switch {
	case p.isPunct("["):
		p.next()
		if d.Mod != ModNone {
			return nil, p.errf(name.line, "%s: optional data cannot be an array", d.Name)
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		d.Mod, d.Size = ModFixed, v
		if _, err := p.punct("]"); err != nil {
			return nil, err
		}
	case p.isPunct("<"):
		p.next()
		if d.Mod != ModNone {
			return nil, p.errf(name.line, "%s: optional data cannot be an array", d.Name)
		}
		d.Mod = ModVar
		if !p.isPunct(">") {
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			d.Size = v
		}
		if _, err := p.punct(">"); err != nil {
			return nil, err
		}
	}
	switch {
	case d.Kind == KindOpaque && (d.Mod == ModNone || d.Mod == ModOptional):
		return nil, p.errf(name.line, "%s: opaque needs [N] or <N>", d.Name)
	case d.Kind == KindString && d.Mod != ModVar:
		return nil, p.errf(name.line, "%s: string needs <N>", d.Name)
	}
	return d, nil
}

func (p *parser) programDef(spec *Spec) error {
	p.next()
	name, err := p.ident()
	if err != nil {
		return err
	}
	if _, err := p.punct("{"); err != nil {
		return err
	}
	prog := &Program{Name: name.text, Line: name.line, File: p.file}
	for !p.isPunct("}") {
		v, err := p.versionDef()
		if err != nil {
			return err
		}
		prog.Versions = append(prog.Versions, *v)
	}
	if len(prog.Versions) == 0 {
		return p.errf(name.line, "program %s has no versions", prog.Name)
	}
	p.next()
	if prog.Number, err = p.equalsValue(); err != nil {
		return err
	}
	if _, err := p.punct(";"); err != nil {
		return err
	}
	spec.Programs = append(spec.Programs, prog)
	return nil
}

func (p *parser) equalsValue() (Value, error) {
	if _, err := p.punct("="); err != nil {
		return Value{}, err
	}
	return p.value()
}

func (p *parser) versionDef() (*Version, error) {
	if err := p.keyword("version"); err != nil {
		return nil, err
	}
	name, err := p.ident()
	if err != nil {
		return nil, err
	}
	if _, err := p.punct("{"); err != nil {
		return nil, err
	}
	v := &Version{Name: name.text, Line: name.line}
	for !p.isPunct("}") {
		pr, err := p.procDef()
		if err != nil {
			return nil, err
		}
		v.Procs = append(v.Procs, *pr)
	}
	if len(v.Procs) == 0 {
		return nil, p.errf(name.line, "version %s has no procedures", v.Name)
	}
	p.next()
	if v.Number, err = p.equalsValue(); err != nil {
		return nil, err
	}
	if _, err := p.punct(";"); err != nil {
		return nil, err
	}
	return v, nil
}

func (p *parser) procDef() (*Procedure, error) {
	var res Decl
	if err := p.typeSpec(&res); err != nil {
		return nil, err
	}
	name, err := p.ident()
	if err != nil {
		return nil, err
	}
	pr := &Procedure{Name: name.text, Result: res, Line: name.line}
	if _, err := p.punct("("); err != nil {
		return nil, err
	}
	for {
		var a Decl
		if err := p.typeSpec(&a); err != nil {
			return nil, err
		}
		if a.Kind != KindVoid {
			pr.Args = append(pr.Args, a)
		}
		if p.isPunct(",") {
			p.next()
			continue
		}
		break
	}
	if _, err := p.punct(")"); err != nil {
		return nil, err
	}
	if pr.Number, err = p.equalsValue(); err != nil {
		return nil, err
	}
	if _, err := p.punct(";"); err != nil {
		return nil, err
	}
	return pr, nil
}

func (s *Spec) checkDuplicates() error {
	seen := map[string]string{}
	add := func(file string, line int, name, what string) error {
		if prev, ok := seen[name]; ok {
			return &Error{File: file, Line: line, Msg: fmt.Sprintf("%s %q redefines %s", what, name, prev)}
		}
		seen[name] = fmt.Sprintf("an earlier %s", what)
		return nil
	}
	for _, c := range s.Consts {
		if err := add(c.File, c.Line, c.Name, "constant"); err != nil {
			return err
		}
	}
	types := map[string]bool{}
	for _, d := range s.Defs {
		if types[d.DefName()] {
			return &Error{File: d.DefFile(), Line: d.DefLine(), Msg: fmt.Sprintf("type %q redefined", d.DefName())}
		}
		types[d.DefName()] = true
		if e, ok := d.(*Enum); ok {
			for _, v := range e.Values {
				if err := add(e.File, v.Line, v.Name, "enum member or constant"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Merge combines specifications, in order, into one.
func Merge(specs ...*Spec) (*Spec, error) {
	out := &Spec{Name: "merged"}
	for _, s := range specs {
		out.Consts = append(out.Consts, s.Consts...)
		out.Defs = append(out.Defs, s.Defs...)
		out.Programs = append(out.Programs, s.Programs...)
	}
	if err := out.checkDuplicates(); err != nil {
		return nil, err
	}
	return out, nil
}
