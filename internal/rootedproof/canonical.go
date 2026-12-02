package rootedproof

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Wire limits are checked before typed decoding. The pass-one proof envelope
// budget is 128 KiB. The pass-two census request/certificate is admitted by
// the two-pass policy up to a 1 MiB hard ceiling, bounded further by the
// remaining acquisition reservation; it uses MaxCensusWireBytes without
// changing any pass-one limit. Nesting is deliberately much smaller than the
// JSON decoder's recursion limit.
const (
	MaxWireBytes       = 128 << 10
	MaxCensusWireBytes = 1 << 20
	MaxWireDepth       = 32

	// RootedCensusLiveBytes is the private live census ceiling. It exists
	// only for the local, explicitly non-replayable answer path: the live
	// worker and verifier may handle a signed certificate larger than the
	// portable 1 MiB ceiling, but that result must never be published or
	// replayed as the portable package. Portable decoding, signing and
	// admission still enforce MaxCensusWireBytes and the portable statement
	// hard limit.
	RootedCensusLiveBytes = 64 << 20
)

// ErrCanonicalTooLarge reports a canonical payload that exceeds its wire
// limit. Callers with their own typed wire-size refusal (the rooted worker's
// ErrRootedEnvelopeTooLarge) map this sentinel instead of reporting a generic
// encoding failure.
var ErrCanonicalTooLarge = errors.New("rooted canonical wire payload exceeds the size limit")

// EncodeCanonical renders v as canonical wire JSON: UTF-8, object keys sorted
// lexicographically, no whitespace outside strings, Go encoding/json string
// escaping, canonical decimal integers and no floating-point values. It
// enforces the pass-one MaxWireBytes ceiling.
func EncodeCanonical(v any) ([]byte, error) {
	return encodeCanonicalLimited(v, MaxWireBytes)
}

// EncodeCensusCanonical renders one pass-two census request or certificate
// under the census wire ceiling. The caller still applies the two-pass
// soft/hard policy and the remaining reservation; this is only the outer
// canonical bound.
func EncodeCensusCanonical(v any) ([]byte, error) {
	return encodeCanonicalLimited(v, MaxCensusWireBytes)
}

// EncodeCensusCanonicalLive renders one pass-two census statement or
// certificate under the private live ceiling. The canonical bytes are
// identical to EncodeCensusCanonical for any payload within the portable
// limit; only the size refusal differs. The result is not a publishable or
// replayable portable artifact.
func EncodeCensusCanonicalLive(v any) ([]byte, error) {
	return encodeCanonicalLimited(v, RootedCensusLiveBytes)
}

func encodeCanonicalLimited(v any, limit int) ([]byte, error) {
	if err := validateCanonicalValue(reflect.ValueOf(v), 0); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonical wire marshal: %w", err)
	}
	if err := scanStrictJSON(raw); err != nil {
		return nil, fmt.Errorf("canonical wire marshal is not strict: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("canonical wire decode: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, doc); err != nil {
		return nil, err
	}
	if buf.Len() > limit {
		return nil, fmt.Errorf("%w: canonical wire payload is %d bytes, exceeding the %d byte limit",
			ErrCanonicalTooLarge, buf.Len(), limit)
	}
	return buf.Bytes(), nil
}

// wireValidator is implemented by every decoded wire payload.
type wireValidator interface {
	validate() error
}

func decodeCanonical(raw []byte, out wireValidator) error {
	return decodeCanonicalLimited(raw, out, MaxWireBytes)
}

func decodeCanonicalLimited(raw []byte, out wireValidator, limit int) error {
	if len(raw) > limit {
		return fmt.Errorf("rooted wire payload is %d bytes, exceeding the %d byte limit", len(raw), limit)
	}
	if !utf8.Valid(raw) {
		return errors.New("rooted wire payload is not valid UTF-8")
	}
	if err := scanStrictJSON(raw); err != nil {
		return fmt.Errorf("rooted wire JSON is not strict: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("rooted wire decode: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("rooted wire payload has trailing content")
		}
		return fmt.Errorf("rooted wire payload has trailing content: %w", err)
	}
	if err := out.validate(); err != nil {
		return err
	}
	canonical, err := encodeCanonicalLimited(out, limit)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, canonical) {
		return errors.New("rooted wire payload is not canonical")
	}
	return nil
}

// scanStrictJSON walks the token stream before typed decoding. It rejects
// duplicate object members (case-folded, because encoding/json matches field
// names case-insensitively), excessive nesting and non-integer or noncanonical
// numbers. Escape and whitespace canonicality is enforced later by the
// byte-for-byte re-encoding check.
func scanStrictJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := scanJSONValue(dec, 0); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("empty JSON document")
		}
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("trailing content after the JSON value")
		}
		return err
	}
	return nil
}

func scanJSONValue(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			depth++
			if depth > MaxWireDepth {
				return fmt.Errorf("JSON nesting exceeds %d", MaxWireDepth)
			}
			seen := make(map[string]string)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return errors.New("JSON object key is not a string")
				}
				folded := strings.ToLower(key)
				if prior, duplicate := seen[folded]; duplicate {
					return fmt.Errorf("duplicate JSON object member %q (conflicts with %q)", key, prior)
				}
				seen[folded] = key
				if err := scanJSONValue(dec, depth); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return errors.New("malformed JSON object")
			}
		case '[':
			depth++
			if depth > MaxWireDepth {
				return fmt.Errorf("JSON nesting exceeds %d", MaxWireDepth)
			}
			for dec.More() {
				if err := scanJSONValue(dec, depth); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return errors.New("malformed JSON array")
			}
		default:
			return fmt.Errorf("unexpected JSON closing delimiter %q", t)
		}
	case json.Number:
		return validateCanonicalInteger(string(t))
	case string, bool, nil:
		return nil
	default:
		return fmt.Errorf("unexpected JSON token %T", tok)
	}
	return nil
}

func validateCanonicalInteger(value string) error {
	if value == "" {
		return errors.New("empty JSON number")
	}
	body := value
	if body[0] == '-' {
		body = body[1:]
		if body == "" {
			return errors.New("invalid JSON number")
		}
	}
	if len(body) > 1 && body[0] == '0' {
		return fmt.Errorf("JSON number %q has a leading zero", value)
	}
	for i := 0; i < len(body); i++ {
		if body[i] < '0' || body[i] > '9' {
			return fmt.Errorf("JSON number %q is not a canonical integer", value)
		}
	}
	if value == "-0" {
		return errors.New("JSON number -0 is not canonical")
	}
	if _, err := strconv.ParseInt(value, 10, 64); err != nil {
		return fmt.Errorf("JSON integer %q is out of range", value)
	}
	return nil
}

func writeCanonicalValue(buf *bytes.Buffer, doc any) error {
	switch v := doc.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		encoded, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(encoded)
	case json.Number:
		if err := validateCanonicalInteger(string(v)); err != nil {
			return err
		}
		buf.WriteString(string(v))
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encoded, err := json.Marshal(key)
			if err != nil {
				return err
			}
			buf.Write(encoded)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, v[key]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical JSON value %T", doc)
	}
	return nil
}

// validateCanonicalValue rejects floats, invalid UTF-8 strings and nesting
// that could not be represented within the wire limits.
func validateCanonicalValue(v reflect.Value, depth int) error {
	if !v.IsValid() {
		return nil
	}
	if depth > MaxWireDepth {
		return fmt.Errorf("wire value nesting exceeds %d", MaxWireDepth)
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return validateCanonicalValue(v.Elem(), depth+1)
	case reflect.Struct:
		typ := v.Type()
		for i := 0; i < v.NumField(); i++ {
			field := typ.Field(i)
			if field.PkgPath != "" {
				continue
			}
			tag := field.Tag.Get("json")
			if strings.Split(tag, ",")[0] == "-" {
				continue
			}
			if err := validateCanonicalValue(v.Field(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if err := validateCanonicalValue(v.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return fmt.Errorf("wire object keys must be strings, got %s", v.Type().Key())
		}
		for _, key := range v.MapKeys() {
			if err := validateCanonicalValue(key, depth+1); err != nil {
				return err
			}
			if err := validateCanonicalValue(v.MapIndex(key), depth+1); err != nil {
				return err
			}
		}
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return errors.New("wire value string is not valid UTF-8")
		}
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return nil
	case reflect.Float32, reflect.Float64:
		return errors.New("wire values must not contain floating-point numbers")
	default:
		return fmt.Errorf("unsupported wire value kind %s", v.Kind())
	}
	return nil
}
