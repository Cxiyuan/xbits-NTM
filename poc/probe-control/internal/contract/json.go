package contract

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	MaxJSONDepth       = 8
	MaxJSONMembers     = 16384
	MaxJSONStringBytes = 4096
	MaxSafeInteger     = int64(9007199254740991)
)

// Kind identifies a strict JSON value.
type Kind uint8

const (
	KindNull Kind = iota
	KindBool
	KindInt
	KindString
	KindArray
	KindObject
)

// Value is an immutable-by-convention JSON value. Its internal containers are
// never returned by accessors.
type Value struct {
	kind Kind
	b    bool
	i    int64
	s    string
	arr  []Value
	obj  map[string]Value
}

func NullValue() Value           { return Value{kind: KindNull} }
func BoolValue(v bool) Value     { return Value{kind: KindBool, b: v} }
func IntValue(v int64) Value     { return Value{kind: KindInt, i: v} }
func StringValue(v string) Value { return Value{kind: KindString, s: v} }
func ArrayValue(v []Value) Value { return Value{kind: KindArray, arr: cloneValues(v)} }
func ObjectValue(v map[string]Value) Value {
	return Value{kind: KindObject, obj: cloneObject(v)}
}

func (v Value) Kind() Kind   { return v.kind }
func (v Value) IsNull() bool { return v.kind == KindNull }
func (v Value) Bool() (bool, bool) {
	return v.b, v.kind == KindBool
}
func (v Value) Int() (int64, bool) {
	return v.i, v.kind == KindInt
}
func (v Value) String() (string, bool) {
	return v.s, v.kind == KindString
}
func (v Value) Len() int {
	switch v.kind {
	case KindArray:
		return len(v.arr)
	case KindObject:
		return len(v.obj)
	default:
		return -1
	}
}
func (v Value) Lookup(key string) (Value, bool) {
	if v.kind != KindObject {
		return Value{}, false
	}
	x, ok := v.obj[key]
	return x, ok
}
func (v Value) Array() ([]Value, bool) {
	if v.kind != KindArray {
		return nil, false
	}
	return cloneValues(v.arr), true
}
func (v Value) Fields() (map[string]Value, bool) {
	if v.kind != KindObject {
		return nil, false
	}
	return cloneObject(v.obj), true
}
func (v Value) Keys() []string {
	if v.kind != KindObject {
		return nil
	}
	out := make([]string, 0, len(v.obj))
	for k := range v.obj {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func (v Value) Clone() Value { return cloneValue(v) }

func cloneValue(v Value) Value {
	switch v.kind {
	case KindArray:
		v.arr = cloneValues(v.arr)
	case KindObject:
		v.obj = cloneObject(v.obj)
	}
	return v
}
func cloneValues(in []Value) []Value {
	if in == nil {
		return nil
	}
	out := make([]Value, len(in))
	for i := range in {
		out[i] = cloneValue(in[i])
	}
	return out
}
func cloneObject(in map[string]Value) map[string]Value {
	if in == nil {
		return nil
	}
	out := make(map[string]Value, len(in))
	for k, v := range in {
		out[k] = cloneValue(v)
	}
	return out
}

// WithoutKeys returns an object copy with the named keys removed.
func (v Value) WithoutKeys(keys ...string) Value {
	if v.kind != KindObject {
		return v
	}
	out := cloneObject(v.obj)
	for _, k := range keys {
		delete(out, k)
	}
	return Value{kind: KindObject, obj: out}
}

// WithField returns an object copy with one field replaced.
func (v Value) WithField(key string, child Value) Value {
	if v.kind != KindObject {
		return v
	}
	out := cloneObject(v.obj)
	out[key] = cloneValue(child)
	return Value{kind: KindObject, obj: out}
}

// ParseLimits controls strict parsing.
type ParseLimits struct {
	MaxBytes       int
	MaxDepth       int
	MaxMembers     int
	MaxStringBytes int
}

var (
	DefaultParseLimits = ParseLimits{
		MaxBytes:       4 * 1024 * 1024,
		MaxDepth:       MaxJSONDepth,
		MaxMembers:     MaxJSONMembers,
		MaxStringBytes: MaxJSONStringBytes,
	}
	SmallParseLimits = ParseLimits{
		MaxBytes:       32 * 1024,
		MaxDepth:       MaxJSONDepth,
		MaxMembers:     MaxJSONMembers,
		MaxStringBytes: MaxJSONStringBytes,
	}
	CommandParseLimits = ParseLimits{
		MaxBytes:       16 * 1024,
		MaxDepth:       MaxJSONDepth,
		MaxMembers:     MaxJSONMembers,
		MaxStringBytes: MaxJSONStringBytes,
	}
)

func normalizeLimits(l ParseLimits) ParseLimits {
	d := DefaultParseLimits
	if l.MaxBytes == 0 {
		l.MaxBytes = d.MaxBytes
	}
	if l.MaxDepth == 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxMembers == 0 {
		l.MaxMembers = d.MaxMembers
	}
	if l.MaxStringBytes == 0 {
		l.MaxStringBytes = d.MaxStringBytes
	}
	return l
}

type jsonParser struct {
	data    []byte
	pos     int
	limits  ParseLimits
	members int
}

// ParseStrictJSON parses one strict JSON value. It rejects duplicate keys,
// unsafe numbers, non-UTF-8 bytes, NUL, unpaired surrogates, trailing data,
// and depth/member/string limits.
func ParseStrictJSON(data []byte, limits ParseLimits) (Value, *ValidationError) {
	limits = normalizeLimits(limits)
	if len(data) > limits.MaxBytes {
		return Value{}, fail(ERR_LIMIT, "document")
	}
	if len(data) == 0 {
		return Value{}, fail(ERR_SCHEMA, "document")
	}
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) || !utf8.Valid(data) {
		return Value{}, fail(ERR_SCHEMA, "document")
	}
	p := &jsonParser{data: data, limits: limits}
	p.skipWS()
	v, err := p.parseValue(0)
	if err != nil {
		return Value{}, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return Value{}, fail(ERR_SCHEMA, "document.trailing")
	}
	return v, nil
}

func (p *jsonParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) parseValue(depth int) (Value, *ValidationError) {
	p.skipWS()
	if p.pos >= len(p.data) {
		return Value{}, fail(ERR_SCHEMA, "$")
	}
	switch p.data[p.pos] {
	case 'n':
		if p.consumeLiteral("null") {
			return NullValue(), nil
		}
	case 't':
		if p.consumeLiteral("true") {
			return BoolValue(true), nil
		}
	case 'f':
		if p.consumeLiteral("false") {
			return BoolValue(false), nil
		}
	case '"':
		s, err := p.parseString()
		if err != nil {
			return Value{}, err
		}
		return StringValue(s), nil
	case '[':
		if depth+1 > p.limits.MaxDepth {
			return Value{}, fail(ERR_LIMIT, "$")
		}
		return p.parseArray(depth + 1)
	case '{':
		if depth+1 > p.limits.MaxDepth {
			return Value{}, fail(ERR_LIMIT, "$")
		}
		return p.parseObject(depth + 1)
	default:
		if p.data[p.pos] == '-' || (p.data[p.pos] >= '0' && p.data[p.pos] <= '9') {
			return p.parseNumber()
		}
	}
	return Value{}, fail(ERR_SCHEMA, "$")
}

func (p *jsonParser) consumeLiteral(lit string) bool {
	if p.pos+len(lit) > len(p.data) || string(p.data[p.pos:p.pos+len(lit)]) != lit {
		return false
	}
	p.pos += len(lit)
	return true
}

func (p *jsonParser) parseArray(depth int) (Value, *ValidationError) {
	p.pos++
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return ArrayValue(nil), nil
	}
	var out []Value
	for {
		v, err := p.parseValue(depth)
		if err != nil {
			return Value{}, err
		}
		out = append(out, v)
		p.skipWS()
		if p.pos >= len(p.data) {
			return Value{}, fail(ERR_SCHEMA, "$")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return ArrayValue(out), nil
		default:
			return Value{}, fail(ERR_SCHEMA, "$")
		}
	}
}

func (p *jsonParser) parseObject(depth int) (Value, *ValidationError) {
	p.pos++
	p.skipWS()
	out := make(map[string]Value)
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return ObjectValue(out), nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return Value{}, fail(ERR_SCHEMA, "$")
		}
		key, err := p.parseString()
		if err != nil {
			return Value{}, err
		}
		if _, exists := out[key]; exists {
			return Value{}, fail(ERR_SCHEMA, key)
		}
		p.members++
		if p.members > p.limits.MaxMembers {
			return Value{}, fail(ERR_LIMIT, "$")
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return Value{}, fail(ERR_SCHEMA, key)
		}
		p.pos++
		v, err := p.parseValue(depth)
		if err != nil {
			return Value{}, err
		}
		out[key] = v
		p.skipWS()
		if p.pos >= len(p.data) {
			return Value{}, fail(ERR_SCHEMA, "$")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return ObjectValue(out), nil
		default:
			return Value{}, fail(ERR_SCHEMA, "$")
		}
	}
}

func (p *jsonParser) parseString() (string, *ValidationError) {
	p.pos++
	out := make([]byte, 0, 16)
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			if len(out) > p.limits.MaxStringBytes {
				return "", fail(ERR_LIMIT, "string")
			}
			return string(out), nil
		}
		if c < 0x20 {
			return "", fail(ERR_SCHEMA, "string")
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", fail(ERR_SCHEMA, "string")
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				out = append(out, esc)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, err := p.parseUnicodeEscape()
				if err != nil {
					return "", err
				}
				if r == 0 {
					return "", fail(ERR_SCHEMA, "string")
				}
				var buf [4]byte
				n := utf8.EncodeRune(buf[:], r)
				out = append(out, buf[:n]...)
			default:
				return "", fail(ERR_SCHEMA, "string")
			}
		} else if c < 0x80 {
			out = append(out, c)
			p.pos++
		} else {
			r, size := utf8.DecodeRune(p.data[p.pos:])
			if r == utf8.RuneError && size == 1 {
				return "", fail(ERR_SCHEMA, "string")
			}
			out = append(out, p.data[p.pos:p.pos+size]...)
			p.pos += size
		}
		if len(out) > p.limits.MaxStringBytes {
			return "", fail(ERR_LIMIT, "string")
		}
	}
	return "", fail(ERR_SCHEMA, "string")
}

func (p *jsonParser) parseUnicodeEscape() (rune, *ValidationError) {
	r, ok := p.readHex4()
	if !ok {
		return 0, fail(ERR_SCHEMA, "string.unicode")
	}
	if 0xD800 <= r && r <= 0xDBFF {
		if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
			return 0, fail(ERR_SCHEMA, "string.surrogate")
		}
		p.pos += 2
		low, ok := p.readHex4()
		if !ok || low < 0xDC00 || low > 0xDFFF {
			return 0, fail(ERR_SCHEMA, "string.surrogate")
		}
		return utf16.DecodeRune(r, low), nil
	}
	if 0xDC00 <= r && r <= 0xDFFF {
		return 0, fail(ERR_SCHEMA, "string.surrogate")
	}
	return r, nil
}

func (p *jsonParser) readHex4() (rune, bool) {
	if p.pos+4 > len(p.data) {
		return 0, false
	}
	var r rune
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		default:
			return 0, false
		}
		r = (r << 4) | rune(v)
	}
	p.pos += 4
	return r, true
}

func (p *jsonParser) parseNumber() (Value, *ValidationError) {
	start := p.pos
	neg := false
	if p.data[p.pos] == '-' {
		neg = true
		p.pos++
		if p.pos >= len(p.data) {
			return Value{}, fail(ERR_SCHEMA, "number")
		}
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return Value{}, fail(ERR_SCHEMA, "number")
		}
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return Value{}, fail(ERR_SCHEMA, "number")
	}
	if p.pos < len(p.data) && (p.data[p.pos] == '.' || p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		return Value{}, fail(ERR_SCHEMA, "number")
	}
	raw := string(p.data[start:p.pos])
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return Value{}, fail(ERR_SCHEMA, "number")
	}
	if n > MaxSafeInteger || n < -MaxSafeInteger {
		return Value{}, fail(ERR_SCHEMA, "number")
	}
	// JSON RFC 8785 has a single canonical representation for zero. Treating
	// -0 as valid would accept non-canonical input and silently erase a signed
	// distinction during canonicalization.
	if raw != strconv.FormatInt(n, 10) {
		return Value{}, fail(ERR_SCHEMA, "number")
	}
	_ = neg
	return IntValue(n), nil
}

// Canonicalize emits RFC 8785-compatible canonical bytes for values in the
// frozen safe-integer subset. Object keys are ordered by UTF-16 code units.
func Canonicalize(v Value) ([]byte, *ValidationError) {
	var out bytes.Buffer
	if err := writeCanonical(&out, v); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writeCanonical(out *bytes.Buffer, v Value) *ValidationError {
	switch v.kind {
	case KindNull:
		out.WriteString("null")
	case KindBool:
		if v.b {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case KindInt:
		if v.i > MaxSafeInteger || v.i < -MaxSafeInteger {
			return fail(ERR_SCHEMA, "number")
		}
		out.WriteString(strconv.FormatInt(v.i, 10))
	case KindString:
		if err := writeJSONString(out, v.s); err != nil {
			return err
		}
	case KindArray:
		out.WriteByte('[')
		for i, x := range v.arr {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeCanonical(out, x); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case KindObject:
		keys := make([]string, 0, len(v.obj))
		for k := range v.obj {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		out.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeJSONString(out, k); err != nil {
				return err
			}
			out.WriteByte(':')
			if err := writeCanonical(out, v.obj[k]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fail(ERR_SCHEMA, "value")
	}
	return nil
}

func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return true
		}
		if ua[i] > ub[i] {
			return false
		}
	}
	return len(ua) < len(ub)
}

func writeJSONString(out *bytes.Buffer, s string) *ValidationError {
	if !utf8.ValidString(s) {
		return fail(ERR_SCHEMA, "string")
	}
	out.WriteByte('"')
	for _, r := range s {
		if r == 0 || (r >= 0xD800 && r <= 0xDFFF) {
			return fail(ERR_SCHEMA, "string")
		}
		switch r {
		case '"':
			out.WriteString("\\\"")
		case '\\':
			out.WriteString("\\\\")
		case '\b':
			out.WriteString("\\b")
		case '\f':
			out.WriteString("\\f")
		case '\n':
			out.WriteString("\\n")
		case '\r':
			out.WriteString("\\r")
		case '\t':
			out.WriteString("\\t")
		default:
			if r < 0x20 {
				out.WriteString("\\u00")
				const hexdigits = "0123456789abcdef"
				out.WriteByte(hexdigits[byte(r)>>4])
				out.WriteByte(hexdigits[byte(r)&0x0f])
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
	return nil
}

// MustCanonicalize is for deterministic constructors in tests and internal
// producers. Callers handling untrusted input must use Canonicalize.
func MustCanonicalize(v Value) []byte {
	b, err := Canonicalize(v)
	if err != nil {
		panic(fmt.Sprintf("canonicalize: %v", err))
	}
	return b
}

func canonicalString(v Value) string     { return string(MustCanonicalize(v)) }
func stringsJoin(parts ...string) string { return strings.Join(parts, "") }
