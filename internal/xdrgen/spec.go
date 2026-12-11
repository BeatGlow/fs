package xdrgen

import "fmt"

// Error is a syntax or semantic error in a specification.
type Error struct {
	File string
	Line int
	Msg  string
}

// Error implements error.
func (e *Error) Error() string {
	if e.Line <= 0 {
		return fmt.Sprintf("%s: %s", e.File, e.Msg)
	}
	return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg)
}

// Spec is a parsed specification. Definitions keep source order.
type Spec struct {
	Name     string
	Consts   []*Const
	Defs     []Def // typedef, enum, struct and union definitions
	Programs []*Program
}

// Def is a named type definition: *Typedef, [*Enum], [*Struct] or [*Union].
type Def interface {
	// DefName returns the specification name of the type.
	DefName() string
	// DefLine returns the source line of the definition.
	DefLine() int
	// DefFile returns the name of the file the definition came from.
	DefFile() string
}

// Value is an integer literal or a constant name.
type Value struct {
	Text string
	Line int
}

// Const is a "const NAME = value;" definition.
type Const struct {
	Name  string
	Value Value
	Line  int
	File  string
}

// Kind is the kind of a type specifier.
type Kind int

// Type specifier kinds.
const (
	KindNamed Kind = iota // reference to a defined type
	KindInt
	KindUint
	KindHyper
	KindUhyper
	KindBool
	KindFloat // float, double and quadruple; rejected by the generator
	KindOpaque
	KindString
	KindVoid
)

// Modifier is the array or optional suffix of a declaration.
type Modifier int

// Declaration modifiers.
const (
	ModNone Modifier = iota
	ModFixed
	ModVar
	ModOptional
)

// Decl is a declaration: a type, a modifier and a name.
type Decl struct {
	Name string
	Kind Kind
	Type string // type name when Kind is KindNamed
	Mod  Modifier
	Size Value // bound for ModFixed and ModVar; Text is empty when unbounded
	Line int
}

// Typedef is "typedef declaration;".
type Typedef struct {
	Decl Decl
	File string
}

// EnumValue is one member of an enum.
type EnumValue struct {
	Name  string
	Value Value
	Line  int
}

// Enum is an enum definition.
type Enum struct {
	Name   string
	Values []EnumValue
	Line   int
	File   string
}

// Struct is a struct definition.
type Struct struct {
	Name   string
	Fields []Decl
	Line   int
	File   string
}

// Arm is one arm of a union: the labels it handles and its declaration.
// Decl is nil for void arms.
type Arm struct {
	Labels  []Value
	Default bool
	Decl    *Decl
	Line    int
}

// Union is a discriminated union definition.
type Union struct {
	Name string
	Disc Decl
	Arms []Arm
	Line int
	File string
}

// Procedure is one procedure of a program version.
type Procedure struct {
	Name   string
	Number Value
	Result Decl // Kind is KindVoid for void
	Args   []Decl
	Line   int
}

// Version is one version block of a program.
type Version struct {
	Name   string
	Number Value
	Procs  []Procedure
	Line   int
}

// Program is a program definition.
type Program struct {
	Name     string
	Number   Value
	Versions []Version
	Line     int
	File     string
}

// DefName implements [Def].
func (t *Typedef) DefName() string { return t.Decl.Name }

// DefLine implements [Def].
func (t *Typedef) DefLine() int { return t.Decl.Line }

// DefFile implements [Def].
func (t *Typedef) DefFile() string { return t.File }

// DefName implements [Def].
func (e *Enum) DefName() string { return e.Name }

// DefLine implements [Def].
func (e *Enum) DefLine() int { return e.Line }

// DefFile implements [Def].
func (e *Enum) DefFile() string { return e.File }

// DefName implements [Def].
func (s *Struct) DefName() string { return s.Name }

// DefLine implements [Def].
func (s *Struct) DefLine() int { return s.Line }

// DefFile implements [Def].
func (s *Struct) DefFile() string { return s.File }

// DefName implements [Def].
func (u *Union) DefName() string { return u.Name }

// DefLine implements [Def].
func (u *Union) DefLine() int { return u.Line }

// DefFile implements [Def].
func (u *Union) DefFile() string { return u.File }
