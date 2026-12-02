package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

var (
	reInvocation = regexp.MustCompile("(?i)\\b(?:is\\s+|are\\s+|was\\s+|were\\s+)?called\\s+with\\s+`?([A-Za-z_][A-Za-z0-9_]*)`?\\s*(?:set\\s+to|==|=|to|as)\\s*`?([A-Za-z0-9_.+-]+)`?")
	reClaim      = regexp.MustCompile(`(?i)\b([A-Za-z][A-Za-z0-9_-]*)\s+claim\b`)
	reOmission   = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:is|are|was|were)\s+(?:never|not)\s+(?:called|invoked|executed)\b`),
		regexp.MustCompile(`(?i)\b(?:omits?|omitted|omission)\b`),
		regexp.MustCompile(`(?i)\bmissing\s+(?:call|invocation|check|check call)\b`),
		regexp.MustCompile(`(?i)\b(?:does|do|did)\s+not\s+(?:call|invoke|execute)\b`),
		regexp.MustCompile(`(?i)\bnever\s+(?:calls?|invokes?|executes?)\b`),
	}
)

// CheckMechanismStatements exposes the pure extraction results from advisory mechanism text:
// invocation, omission, quotations, argument name/value, payload claim/shapes, effect
// and conflict indicators.
type CheckMechanismStatements struct {
	Invocation            bool     `json:"invocation"`
	Omission              bool     `json:"omission"`
	Quote                 string   `json:"quote"`
	OmissionQuote         string   `json:"omission_quote,omitempty"`
	ArgName               string   `json:"arg_name,omitempty"`
	ArgValue              string   `json:"arg_value,omitempty"`
	ClaimWord             string   `json:"claim_word,omitempty"`
	Shapes                []string `json:"shapes,omitempty"`
	ExcludedShapes        []string `json:"excluded_shapes,omitempty"`
	Effect                string   `json:"effect,omitempty"`
	ConflictingInvocation bool     `json:"conflicting_invocation"`
	ConflictingPayload    bool     `json:"conflicting_payload"`
}

// CheckMechanismText extracts the authoritative advisory mechanism text, preferring
// Description over Summary.
func CheckMechanismText(v Vulnerability) string {
	if text := strings.TrimSpace(v.Description); text != "" {
		return text
	}
	return strings.TrimSpace(v.Summary)
}

// normalizeAdvisoryLiteral preserves the builder's literal normalization.
func normalizeAdvisoryLiteral(s string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(s), "`'\""))
}

// ParseCheckMechanism extracts check mechanism statements for a candidate symbol from
// advisory text.
func ParseCheckMechanism(text string, check SymbolRef) CheckMechanismStatements {
	var statements CheckMechanismStatements
	_, name := splitSymbol(check.Symbol)
	sentences := splitAdvisorySentences(text)
	for _, sentence := range sentences {
		if !sentenceMentionsCheck(sentence, check, name) {
			continue
		}
		if m := checkMechanismInvocationMatch(sentence, check, name); m != nil {
			if statements.Invocation &&
				(!strings.EqualFold(statements.ArgName, m[1]) ||
					normalizeAdvisoryLiteral(statements.ArgValue) != normalizeAdvisoryLiteral(m[2])) {
				statements.ConflictingInvocation = true
			}
			statements.Invocation = true
			statements.ArgName = m[1]
			statements.ArgValue = m[2]
			statements.Quote = sentence
			statements.Effect = sentence
		}
		if !negatedOmission(sentence) && checkMechanismOmissionSubjectMatches(sentence, check, name) {
			statements.Omission = true
			if statements.OmissionQuote == "" {
				statements.OmissionQuote = sentence
			}
			if statements.Quote == "" {
				statements.Quote = sentence
			}
		}
		if len(statements.Shapes) == 0 {
			if claim, shapes, excluded, ok := payloadSignals(sentence); ok {
				statements.ClaimWord = claim
				statements.Shapes = shapes
				statements.ExcludedShapes = excluded
			}
		} else if claim, shapes, excluded, ok := payloadSignals(sentence); ok {
			if !strings.EqualFold(statements.ClaimWord, claim) ||
				!sameStringSliceSet(statements.Shapes, shapes) ||
				!sameStringSliceSet(statements.ExcludedShapes, excluded) {
				statements.ConflictingPayload = true
			}
		}
	}
	if len(statements.Shapes) == 0 {
		for _, sentence := range sentences {
			if claim, shapes, excluded, ok := payloadSignals(sentence); ok {
				statements.ClaimWord = claim
				statements.Shapes = shapes
				statements.ExcludedShapes = excluded
				break
			}
		}
	}
	return statements
}

// BindCheckArgumentPredicate maps an advisory argument to its declared formal
// name and index, preserving arbitrary normalized literals. Type-specific
// restrictions belong to the consuming checker, not the shared grammar.
func BindCheckArgumentPredicate(
	statements CheckMechanismStatements,
	formalNames []string,
) (CheckArgumentPredicate, error) {
	if statements.ConflictingInvocation {
		return CheckArgumentPredicate{}, errors.New("advisory names conflicting invocation arguments for the check")
	}
	argName := strings.TrimSpace(statements.ArgName)
	argValue := strings.TrimSpace(statements.ArgValue)
	if argName == "" || argValue == "" {
		return CheckArgumentPredicate{}, errors.New("advisory does not name defective argument and required literal")
	}
	for i, name := range formalNames {
		if strings.EqualFold(name, argName) {
			return CheckArgumentPredicate{
				Name:  name,
				Index: i,
				Value: normalizeAdvisoryLiteral(argValue),
			}, nil
		}
	}
	return CheckArgumentPredicate{}, fmt.Errorf("parameter %q is not declared by formal parameters", argName)
}

func splitSymbol(sym string) (typeName, name string) {
	s := strings.TrimPrefix(sym, "*")
	if i := strings.Index(s, "."); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "", sym
}

func sentenceMentionsCheck(sentence string, check SymbolRef, name string) bool {
	if check.Symbol != "" && strings.Contains(sentence, check.Symbol) {
		return true
	}
	if name == "" {
		return false
	}
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	return re.MatchString(sentence)
}

// checkMechanismInvocationMatch returns the invocation match only when the
// sentence's invocation subject is the candidate declaration. A sentence that
// merely mentions the candidate next to another call must not ground an
// invocation for it.
func checkMechanismInvocationMatch(sentence string, check SymbolRef, name string) []string {
	indices := reInvocation.FindAllStringSubmatchIndex(sentence, -1)
	if len(indices) == 0 {
		return nil
	}
	matches := reInvocation.FindAllStringSubmatch(sentence, -1)
	for i, loc := range indices {
		if checkMechanismSubjectBeforeMatches(sentence, loc[0], check, name) {
			return matches[i]
		}
	}
	return nil
}

// checkMechanismOmissionSubjectMatches reports whether the candidate is the
// subject of an omission predicate (or the direct object of an omission verb
// such as "omits"). A sentence that contains another omitted call while only
// mentioning the candidate must not ground an omission for it.
func checkMechanismOmissionSubjectMatches(sentence string, check SymbolRef, name string) bool {
	for _, re := range reOmission {
		for _, loc := range re.FindAllStringIndex(sentence, -1) {
			subjectAt := checkMechanismSkipAuxiliaryWords(sentence, loc[0])
			if checkMechanismSubjectBeforeMatches(sentence, subjectAt, check, name) {
				return true
			}
			if checkMechanismObjectMatches(sentence, loc[1], check, name) {
				return true
			}
		}
	}
	return false
}

func checkMechanismSkipAuxiliaryWords(sentence string, index int) int {
	for {
		token, begin := checkMechanismTokenBefore(sentence, index)
		switch strings.ToLower(token) {
		case "is", "are", "was", "were", "be", "been", "being", "not", "never", "also", "still":
			index = begin
		default:
			return index
		}
	}
}

func checkMechanismSubjectBeforeMatches(sentence string, index int, check SymbolRef, name string) bool {
	token, begin := checkMechanismTokenBefore(sentence, index)
	if checkMechanismTokenIsSubject(token, check, name) {
		return true
	}
	if checkMechanismGenericSubjectNoun(token) {
		previous, _ := checkMechanismTokenBefore(sentence, begin)
		return checkMechanismTokenIsSubject(previous, check, name)
	}
	return false
}

func checkMechanismTokenIsSubject(token string, check SymbolRef, name string) bool {
	token = strings.Trim(token, "`'\"()[]{}<>,;:!?")
	token = strings.TrimPrefix(token, "*")
	if token == "" || name == "" {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) == 0 || parts[len(parts)-1] != name {
		return false
	}
	checkType, _ := splitSymbol(check.Symbol)
	if checkType == "" || len(parts) == 1 {
		return true
	}
	return parts[len(parts)-2] == checkType
}

func checkMechanismGenericSubjectNoun(token string) bool {
	switch strings.ToLower(strings.Trim(token, "`'\"()[]{}<>,;:!?")) {
	case "check", "checks", "method", "methods", "function", "functions",
		"call", "calls", "invocation", "invocations", "helper", "helpers", "routine", "routines":
		return true
	}
	return false
}

// checkMechanismTokenBefore returns the identifier token immediately before
// index, unwrapping a surrounding quote, plus the token's start offset.
func checkMechanismTokenBefore(sentence string, index int) (string, int) {
	i := index
	for i > 0 && unicode.IsSpace(rune(sentence[i-1])) {
		i--
	}
	if i == 0 {
		return "", 0
	}
	if quote := sentence[i-1]; quote == '`' || quote == '"' || quote == '\'' {
		i--
		end := i
		for i > 0 && sentence[i-1] != quote {
			i--
		}
		if i > 0 {
			i--
		}
		return strings.TrimSpace(sentence[i:end]), i
	}
	end := i
	for i > 0 {
		c := sentence[i-1]
		if checkMechanismIdentifierByte(c) || c == '.' || c == '*' {
			i--
			continue
		}
		break
	}
	return sentence[i:end], i
}

func checkMechanismObjectMatches(sentence string, index int, check SymbolRef, name string) bool {
	for range 8 {
		token, next, ok := checkMechanismTokenAfter(sentence, index)
		if !ok {
			return false
		}
		if checkMechanismTokenIsSubject(token, check, name) {
			return true
		}
		if !checkMechanismObjectStopWord(token) {
			return false
		}
		index = next
	}
	return false
}

func checkMechanismTokenAfter(sentence string, index int) (string, int, bool) {
	for i := index; i < len(sentence); {
		c := sentence[i]
		if unicode.IsSpace(rune(c)) {
			i++
			continue
		}
		if c == '`' || c == '"' || c == '\'' {
			end := strings.IndexByte(sentence[i+1:], c)
			if end < 0 {
				return "", len(sentence), false
			}
			return strings.TrimSpace(sentence[i+1 : i+1+end]), i + 1 + end + 1, true
		}
		if checkMechanismIdentifierByte(c) || c == '.' || c == '*' {
			start := i
			for i < len(sentence) {
				next := sentence[i]
				if checkMechanismIdentifierByte(next) || next == '.' || next == '*' {
					i++
					continue
				}
				break
			}
			return sentence[start:i], i, true
		}
		i++
	}
	return "", len(sentence), false
}

func checkMechanismObjectStopWord(token string) bool {
	switch strings.ToLower(strings.Trim(token, "`'\"()[]{}<>,;:!?")) {
	case "the", "a", "an", "to", "of", "from", "in", "by", "for", "on", "at",
		"call", "calls", "called", "calling", "invocation", "invocations",
		"invoke", "invokes", "invoking", "execute", "executes", "executing",
		"check", "checks", "method", "methods", "function", "functions",
		"helper", "helpers", "routine", "routines", "is", "are", "was", "were",
		"be", "been", "being", "not", "never", "also", "it":
		return true
	}
	return false
}

func checkMechanismIdentifierByte(b byte) bool {
	return b == '_' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func negatedOmission(sentence string) bool {
	lower := strings.ToLower(sentence)
	for _, phrase := range []string{
		"not omitted", "never omitted", "not missing", "not absent", "no omission",
	} {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

func sameStringSliceSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]bool, len(a))
	for _, s := range a {
		seen[strings.ToLower(s)] = true
	}
	for _, s := range b {
		if !seen[strings.ToLower(s)] {
			return false
		}
	}
	return true
}

func payloadSignals(sentence string) (claimWord string, shapes, excluded []string, ok bool) {
	lower := strings.ToLower(sentence)
	if !strings.Contains(lower, "array") && !strings.Contains(lower, "[]string") && !strings.Contains(lower, "slice") {
		return "", nil, nil, false
	}
	if m := reClaim.FindStringSubmatch(sentence); m != nil {
		claimWord = strings.ToLower(m[1])
	}
	shapes = []string{"array"}
	if strings.Contains(lower, "rather than a single string") ||
		strings.Contains(lower, "rather than string") ||
		strings.Contains(lower, "instead of a string") ||
		strings.Contains(lower, "not a string") {
		excluded = []string{"string"}
	}
	return claimWord, shapes, excluded, true
}

func splitAdvisorySentences(text string) []string {
	var out []string
	rs := []rune(text)
	start := 0
	flush := func(end int) {
		s := strings.TrimSpace(string(rs[start:end]))
		if s != "" {
			out = append(out, s)
		}
		start = end
	}
	for i := 0; i < len(rs); i++ {
		switch rs[i] {
		case '.', '!', '?':
			if i+1 == len(rs) || unicode.IsSpace(rs[i+1]) {
				flush(i + 1)
				for i+1 < len(rs) && unicode.IsSpace(rs[i+1]) {
					i++
				}
				start = i + 1
			}
		case '\n', ';':
			flush(i)
			start = i + 1
		}
	}
	flush(len(rs))
	return out
}
