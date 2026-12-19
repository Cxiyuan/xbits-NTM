package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	platformtls "github.com/Cxiyuan/xbits-NTM/poc/platform-tls"
)

// InputError is returned by the request-shape and semantic validators. The API
// layer maps Status/Code directly and never includes the original request body
// in an error message.
type InputError struct {
	Status   int
	Code     string
	Message  string
	Category Category
	Field    string
}

func (e *InputError) Error() string {
	return e.Message
}

type ParsedInput struct {
	Category Category
	Values   map[string]any
}

type fieldIssue struct {
	Field   string
	Message string
}

func invalidRequest(message string) *InputError {
	return &InputError{Status: 400, Code: "invalid_request", Message: message}
}

func invalidJSON(message string) *InputError {
	return &InputError{Status: 400, Code: "invalid_json", Message: message}
}

func parseStrictJSONObject(body []byte) (map[string]json.RawMessage, *InputError) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, invalidJSON("request body must contain one JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := scanJSONValue(decoder); err != nil {
		return nil, invalidJSON("request body must be one valid JSON value without duplicate object keys")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalidJSON("request body must contain exactly one JSON object")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		return nil, invalidJSON("request body must be a JSON object")
	}
	return object, nil
}

func scanJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("object key is not a string")
			}
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate object key")
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("unterminated object")
		}
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("unterminated array")
		}
	default:
		return fmt.Errorf("unexpected delimiter")
	}
	return nil
}

func requireExactObject(raw json.RawMessage, required []string) (map[string]json.RawMessage, *InputError) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, invalidRequest("nested settings value must be an object")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &object); err != nil || object == nil {
		return nil, invalidRequest("nested settings value must be an object")
	}
	if len(object) != len(required) {
		return nil, invalidRequest("settings object must contain exactly the declared properties")
	}
	for _, name := range required {
		if _, exists := object[name]; !exists {
			return nil, invalidRequest("settings object is missing a required property")
		}
	}
	return object, nil
}

func requireNonNull(raw json.RawMessage, name string) *InputError {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return invalidRequest(name + " must not be null")
	}
	return nil
}

func decodeInteger(raw json.RawMessage, name string) (int64, *InputError) {
	if err := requireNonNull(raw, name); err != nil {
		return 0, err
	}
	var value int64
	if err := json.Unmarshal(raw, &value); err != nil {
		return 0, invalidRequest(name + " must be an integer")
	}
	return value, nil
}

func decodeBoolean(raw json.RawMessage, name string) (bool, *InputError) {
	if err := requireNonNull(raw, name); err != nil {
		return false, err
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return false, invalidRequest(name + " must be a boolean")
	}
	return value, nil
}

func decodeStringArray(raw json.RawMessage, name string) ([]string, *InputError) {
	if err := requireNonNull(raw, name); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, invalidRequest(name + " must be an array of strings")
	}
	var elements []json.RawMessage
	if err := json.Unmarshal(trimmed, &elements); err != nil {
		return nil, invalidRequest(name + " must be an array of strings")
	}
	values := make([]string, 0, len(elements))
	for _, element := range elements {
		trimmedElement := bytes.TrimSpace(element)
		if len(trimmedElement) == 0 || trimmedElement[0] != '"' {
			return nil, invalidRequest(name + " must contain only strings")
		}
		var value string
		if err := json.Unmarshal(trimmedElement, &value); err != nil {
			return nil, invalidRequest(name + " must contain only strings")
		}
		values = append(values, value)
	}
	return values, nil
}

// NormalizePlatformIP validates and canonicalizes an operator platform IP. An
// empty value is an explicit clear and returns "", nil. The shared platform-tls
// validator rejects unspecified/loopback/multicast/link-local/broadcast classes
// in both settings and configuration parsing.
func NormalizePlatformIP(value string) (string, error) {
	normalized, err := platformtls.NormalizePlatformIPValue(value)
	if err != nil {
		return "", errors.New("platform_ip must be a routable IPv4 or IPv6 literal")
	}
	return normalized, nil
}

// ParsePlatformIPInput recognizes the saved-platform-IP body:
// {"platform_ip":"<literal>"}. It returns present=false when the body does not
// contain platform_ip so the revisioned broker parser handles it unchanged.
func ParsePlatformIPInput(body []byte) (string, bool, *InputError) {
	object, shapeErr := parseStrictJSONObject(body)
	if shapeErr != nil {
		return "", false, nil
	}
	raw, present := object["platform_ip"]
	if !present {
		return "", false, nil
	}
	if len(object) != 1 {
		return "", true, invalidRequest("platform_ip must be sent alone")
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", true, invalidRequest("platform_ip must be a string")
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, invalidRequest("platform_ip must be a string")
	}
	normalized, err := NormalizePlatformIP(value)
	if err != nil {
		return "", true, &InputError{
			Status:   422,
			Code:     "invalid_platform_ip",
			Message:  err.Error(),
			Category: CategoryPlatform,
			Field:    "platform_ip",
		}
	}
	return normalized, true, nil
}

func ParsePlatformInput(body []byte) (ParsedInput, *InputError) {
	object, shapeErr := parseStrictJSONObject(body)
	if shapeErr != nil {
		return ParsedInput{}, shapeErr
	}
	if len(object) != 1 {
		return ParsedInput{}, invalidRequest("platform settings must contain exactly kafka_brokers")
	}
	rawBrokers, exists := object["kafka_brokers"]
	if !exists {
		return ParsedInput{}, invalidRequest("kafka_brokers is required")
	}
	brokers, shapeErr := decodeStringArray(rawBrokers, "kafka_brokers")
	if shapeErr != nil {
		return ParsedInput{}, shapeErr
	}
	normalized, issues := validateBrokerInputs(brokers)
	if len(issues) > 0 {
		return ParsedInput{}, settingsValidationError(CategoryPlatform, issues)
	}
	brokerValues := make([]any, len(normalized))
	for index := range normalized {
		brokerValues[index] = normalized[index]
	}
	return ParsedInput{Category: CategoryPlatform, Values: map[string]any{"kafka_brokers": brokerValues}}, nil
}

func ParseProbeConfigInput(category Category, body []byte) (ParsedInput, *InputError) {
	if !IsProbeCategory(category) {
		return ParsedInput{}, &InputError{Status: 400, Code: "invalid_category", Message: "category must be capture, recording, filters, suppression, or normalization"}
	}
	object, shapeErr := parseStrictJSONObject(body)
	if shapeErr != nil {
		return ParsedInput{}, shapeErr
	}
	switch category {
	case CategoryCapture:
		return parseCaptureInput(object)
	case CategoryRecording:
		return parseRecordingInput(object)
	case CategoryFilters:
		return parseFilterInput(object)
	case CategorySuppression:
		return parseSuppressionInput(object)
	case CategoryNormalization:
		return parseNormalizationInput(object)
	default:
		return ParsedInput{}, &InputError{Status: 400, Code: "invalid_category", Message: "unsupported settings category"}
	}
}

func requireTopLevelFields(object map[string]json.RawMessage, fields ...string) *InputError {
	if len(object) != len(fields) {
		return invalidRequest("settings body must contain exactly the declared category properties")
	}
	for _, field := range fields {
		if _, exists := object[field]; !exists {
			return invalidRequest("settings body is missing a required property")
		}
	}
	return nil
}

func parseCaptureInput(object map[string]json.RawMessage) (ParsedInput, *InputError) {
	if err := requireTopLevelFields(object, "ring_mib", "warn_percent", "degrade_percent"); err != nil {
		return ParsedInput{}, err
	}
	ring, err := decodeInteger(object["ring_mib"], "ring_mib")
	if err != nil {
		return ParsedInput{}, err
	}
	warn, err := decodeInteger(object["warn_percent"], "warn_percent")
	if err != nil {
		return ParsedInput{}, err
	}
	degrade, err := decodeInteger(object["degrade_percent"], "degrade_percent")
	if err != nil {
		return ParsedInput{}, err
	}
	issues := make([]fieldIssue, 0, 4)
	if ring < 128 || ring > 512 {
		issues = append(issues, fieldIssue{Field: "ring_mib", Message: "ring_mib must be between 128 and 512"})
	}
	if warn < 1 || warn > 99 {
		issues = append(issues, fieldIssue{Field: "warn_percent", Message: "warn_percent must be between 1 and 99"})
	}
	if degrade < 2 || degrade > 100 {
		issues = append(issues, fieldIssue{Field: "degrade_percent", Message: "degrade_percent must be between 2 and 100"})
	}
	if warn >= degrade {
		issues = append(issues, fieldIssue{Field: "degrade_percent", Message: "degrade_percent must be greater than warn_percent"})
	}
	if len(issues) > 0 {
		return ParsedInput{}, settingsValidationError(CategoryCapture, issues)
	}
	return ParsedInput{Category: CategoryCapture, Values: map[string]any{
		"ring_mib": ring, "warn_percent": warn, "degrade_percent": degrade,
	}}, nil
}

func parseRecordingInput(object map[string]json.RawMessage) (ParsedInput, *InputError) {
	if err := requireTopLevelFields(object, "default_ttl_seconds", "max_ttl_seconds", "default_snaplen", "max_artifact_bytes"); err != nil {
		return ParsedInput{}, err
	}
	defaultTTL, err := decodeInteger(object["default_ttl_seconds"], "default_ttl_seconds")
	if err != nil {
		return ParsedInput{}, err
	}
	maxTTL, err := decodeInteger(object["max_ttl_seconds"], "max_ttl_seconds")
	if err != nil {
		return ParsedInput{}, err
	}
	snaplen, err := decodeInteger(object["default_snaplen"], "default_snaplen")
	if err != nil {
		return ParsedInput{}, err
	}
	maxArtifact, err := decodeInteger(object["max_artifact_bytes"], "max_artifact_bytes")
	if err != nil {
		return ParsedInput{}, err
	}
	issues := make([]fieldIssue, 0, 5)
	if defaultTTL < 1 || defaultTTL > 604800 {
		issues = append(issues, fieldIssue{Field: "default_ttl_seconds", Message: "default_ttl_seconds must be between 1 and 604800"})
	}
	if maxTTL < 1 || maxTTL > 604800 {
		issues = append(issues, fieldIssue{Field: "max_ttl_seconds", Message: "max_ttl_seconds must be between 1 and 604800"})
	}
	if snaplen < 64 || snaplen > 262144 {
		issues = append(issues, fieldIssue{Field: "default_snaplen", Message: "default_snaplen must be between 64 and 262144"})
	}
	if maxArtifact < 1 || maxArtifact > 2147483648 {
		issues = append(issues, fieldIssue{Field: "max_artifact_bytes", Message: "max_artifact_bytes must be between 1 and 2147483648"})
	}
	if defaultTTL > maxTTL {
		issues = append(issues, fieldIssue{Field: "default_ttl_seconds", Message: "default_ttl_seconds must be less than or equal to max_ttl_seconds"})
	}
	if len(issues) > 0 {
		return ParsedInput{}, settingsValidationError(CategoryRecording, firstIssuesInSpecOrder(CategoryRecording, issues))
	}
	return ParsedInput{Category: CategoryRecording, Values: map[string]any{
		"default_ttl_seconds": defaultTTL, "max_ttl_seconds": maxTTL,
		"default_snaplen": snaplen, "max_artifact_bytes": maxArtifact,
	}}, nil
}

func parseFilterInput(object map[string]json.RawMessage) (ParsedInput, *InputError) {
	if err := requireTopLevelFields(object, "max_active_sets"); err != nil {
		return ParsedInput{}, err
	}
	value, err := decodeInteger(object["max_active_sets"], "max_active_sets")
	if err != nil {
		return ParsedInput{}, err
	}
	if value < 1 || value > 256 {
		return ParsedInput{}, settingsValidationError(CategoryFilters, []fieldIssue{{Field: "max_active_sets", Message: "max_active_sets must be between 1 and 256"}})
	}
	return ParsedInput{Category: CategoryFilters, Values: map[string]any{"max_active_sets": value}}, nil
}

func parseSuppressionInput(object map[string]json.RawMessage) (ParsedInput, *InputError) {
	if err := requireTopLevelFields(object, "max_entries", "clock_skew_seconds", "command_rate_per_second", "command_rate_burst"); err != nil {
		return ParsedInput{}, err
	}
	maxEntries, err := decodeInteger(object["max_entries"], "max_entries")
	if err != nil {
		return ParsedInput{}, err
	}
	clockSkew, err := decodeInteger(object["clock_skew_seconds"], "clock_skew_seconds")
	if err != nil {
		return ParsedInput{}, err
	}
	rate, err := decodeInteger(object["command_rate_per_second"], "command_rate_per_second")
	if err != nil {
		return ParsedInput{}, err
	}
	burst, err := decodeInteger(object["command_rate_burst"], "command_rate_burst")
	if err != nil {
		return ParsedInput{}, err
	}
	issues := make([]fieldIssue, 0, 4)
	if maxEntries < 1 || maxEntries > 4096 {
		issues = append(issues, fieldIssue{Field: "max_entries", Message: "max_entries must be between 1 and 4096"})
	}
	if clockSkew < 0 || clockSkew > 5 {
		issues = append(issues, fieldIssue{Field: "clock_skew_seconds", Message: "clock_skew_seconds must be between 0 and 5"})
	}
	if rate < 1 || rate > 10000 {
		issues = append(issues, fieldIssue{Field: "command_rate_per_second", Message: "command_rate_per_second must be between 1 and 10000"})
	}
	if burst < 1 || burst > 100000 {
		issues = append(issues, fieldIssue{Field: "command_rate_burst", Message: "command_rate_burst must be between 1 and 100000"})
	}
	if len(issues) > 0 {
		return ParsedInput{}, settingsValidationError(CategorySuppression, issues)
	}
	return ParsedInput{Category: CategorySuppression, Values: map[string]any{
		"max_entries": maxEntries, "clock_skew_seconds": clockSkew,
		"command_rate_per_second": rate, "command_rate_burst": burst,
	}}, nil
}

func parseNormalizationInput(object map[string]json.RawMessage) (ParsedInput, *InputError) {
	if err := requireTopLevelFields(object, "ndpi"); err != nil {
		return ParsedInput{}, err
	}
	ndpi, shapeErr := requireExactObject(object["ndpi"], []string{"ja3s_fingerprint_enabled", "ja4c_fingerprint_enabled", "tls_max_blocks"})
	if shapeErr != nil {
		return ParsedInput{}, shapeErr
	}
	ja3s, err := decodeBoolean(ndpi["ja3s_fingerprint_enabled"], "ndpi.ja3s_fingerprint_enabled")
	if err != nil {
		return ParsedInput{}, err
	}
	ja4c, err := decodeBoolean(ndpi["ja4c_fingerprint_enabled"], "ndpi.ja4c_fingerprint_enabled")
	if err != nil {
		return ParsedInput{}, err
	}
	maxBlocks, err := decodeInteger(ndpi["tls_max_blocks"], "ndpi.tls_max_blocks")
	if err != nil {
		return ParsedInput{}, err
	}
	if maxBlocks < 0 || maxBlocks > 256 {
		return ParsedInput{}, settingsValidationError(CategoryNormalization, []fieldIssue{{Field: "ndpi.tls_max_blocks", Message: "ndpi.tls_max_blocks must be between 0 and 256"}})
	}
	return ParsedInput{Category: CategoryNormalization, Values: map[string]any{
		"ndpi": map[string]any{
			"ja3s_fingerprint_enabled": ja3s,
			"ja4c_fingerprint_enabled": ja4c,
			"tls_max_blocks":           maxBlocks,
		},
	}}, nil
}

func firstIssuesInSpecOrder(category Category, issues []fieldIssue) []fieldIssue {
	spec, ok := Spec(category)
	if !ok {
		return issues
	}
	rank := make(map[string]int, len(spec.Fields))
	for index, field := range spec.Fields {
		rank[field.Field] = index
	}
	ordered := append([]fieldIssue(nil), issues...)
	for i := 1; i < len(ordered); i++ {
		for j := i; j > 0; j-- {
			leftRank, leftOK := rank[ordered[j-1].Field]
			rightRank, rightOK := rank[ordered[j].Field]
			if !leftOK {
				leftRank = len(spec.Fields)
			}
			if !rightOK {
				rightRank = len(spec.Fields)
			}
			if leftRank <= rightRank {
				break
			}
			ordered[j-1], ordered[j] = ordered[j], ordered[j-1]
		}
	}
	return ordered
}

func settingsValidationError(category Category, issues []fieldIssue) *InputError {
	if len(issues) == 0 {
		return nil
	}
	messages := make([]string, 0, len(issues))
	for _, issue := range issues {
		messages = append(messages, issue.Message)
	}
	return &InputError{
		Status:   422,
		Code:     "invalid_settings",
		Message:  strings.Join(messages, "; "),
		Category: category,
		Field:    issues[0].Field,
	}
}

func validateBrokerInputs(inputs []string) ([]string, []fieldIssue) {
	issues := make([]fieldIssue, 0)
	if len(inputs) < 1 || len(inputs) > 16 {
		issues = append(issues, fieldIssue{Field: "kafka_brokers", Message: "kafka_brokers must contain between 1 and 16 endpoints"})
	}
	normalized := make([]string, len(inputs))
	seen := make(map[string]int, len(inputs))
	for index, input := range inputs {
		endpoint, reason := normalizeBroker(input)
		field := fmt.Sprintf("kafka_brokers[%d]", index)
		if reason != "" {
			issues = append(issues, fieldIssue{Field: field, Message: field + " " + reason})
			continue
		}
		normalized[index] = endpoint
		if first, duplicate := seen[endpoint]; duplicate {
			issues = append(issues, fieldIssue{Field: field, Message: fmt.Sprintf("%s duplicates the normalized endpoint at kafka_brokers[%d]", field, first)})
			continue
		}
		seen[endpoint] = index
	}
	return normalized, issues
}

func NormalizePlatformBrokers(inputs []string) ([]string, error) {
	normalized, issues := validateBrokerInputs(inputs)
	if len(issues) > 0 {
		return nil, settingsValidationError(CategoryPlatform, issues)
	}
	return normalized, nil
}

// ValidateCaptureSettings reuses the exact API validator so runtime hooks
// cannot drift from the frozen settings contract.
func ValidateCaptureSettings(value CaptureSettings) error {
	return validateSettingsValue(CategoryCapture, value)
}

// ValidateRecordingSettings reuses the exact API validator for the future
// recording policy.
func ValidateRecordingSettings(value RecordingSettings) error {
	return validateSettingsValue(CategoryRecording, value)
}

// ValidateSuppressionSettings reuses the exact API validator for the
// suppression hot-apply and restart declarations.
func ValidateSuppressionSettings(value SuppressionSettings) error {
	return validateSettingsValue(CategorySuppression, value)
}

// ValidateNormalizationSettings reuses the exact API validator for the nDPI
// normalization snapshot and restart declaration.
func ValidateNormalizationSettings(value NormalizationSettings) error {
	return validateSettingsValue(CategoryNormalization, value)
}

func validateSettingsValue(category Category, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return ErrInvalidRequest
	}
	_, inputErr := ParseProbeConfigInput(category, raw)
	if inputErr != nil {
		return inputErr
	}
	return nil
}

func normalizeBroker(input string) (string, string) {
	if len(input) < 1 || len(input) > 255 {
		return "", "must be between 1 and 255 characters"
	}
	if strings.IndexFunc(input, unicode.IsSpace) >= 0 {
		return "", "must not contain whitespace"
	}
	for _, r := range input {
		if r < 0x20 || r == 0x7f {
			return "", "must not contain control characters"
		}
	}
	if strings.Contains(input, "@") {
		return "", "must not contain credentials or userinfo"
	}
	if strings.Contains(input, "://") {
		return "", "must not contain a URL scheme"
	}
	if strings.ContainsAny(input, "/?#%") {
		return "", "must not contain paths, queries, fragments, or IPv6 zone identifiers"
	}

	if strings.HasPrefix(input, "[") {
		end := strings.IndexByte(input, ']')
		if end <= 1 || end+2 >= len(input) || input[end+1] != ':' {
			return "", "must use [IPv6]:port form"
		}
		if strings.ContainsAny(input[end+1:], "[]") {
			return "", "must use [IPv6]:port form"
		}
		address, err := netip.ParseAddr(input[1:end])
		if err != nil || !address.Is6() || address.Zone() != "" {
			return "", "does not contain a valid IPv6 address"
		}
		port, ok := parseBrokerPort(input[end+2:])
		if !ok {
			return "", "has an invalid port; expected 1..65535 without leading zeros"
		}
		return "[" + address.String() + "]:" + strconv.Itoa(port), ""
	}
	if strings.ContainsAny(input, "[]") {
		return "", "must use [IPv6]:port form for bracketed addresses"
	}

	colonCount := strings.Count(input, ":")
	if colonCount >= 2 {
		address, err := netip.ParseAddr(input)
		if err != nil || !address.Is6() || address.Zone() != "" {
			return "", "does not contain a valid IPv6 address"
		}
		return "[" + address.String() + "]:" + strconv.Itoa(DefaultKafkaPort), ""
	}

	host := input
	port := DefaultKafkaPort
	if colonCount == 1 {
		index := strings.LastIndexByte(input, ':')
		host = input[:index]
		parsedPort, ok := parseBrokerPort(input[index+1:])
		if !ok {
			return "", "has an invalid port; expected 1..65535 without leading zeros"
		}
		port = parsedPort
	}
	if host == "" {
		return "", "does not contain a valid host"
	}
	if address, err := netip.ParseAddr(host); err == nil {
		if !address.Is4() {
			return "", "must use [IPv6]:port form for IPv6 with a port"
		}
		host = address.String()
	} else {
		if !validHostname(host) {
			return "", "does not contain a valid IPv4 address or hostname"
		}
		host = strings.ToLower(host)
	}
	return host + ":" + strconv.Itoa(port), ""
}

func parseBrokerPort(raw string) (int, bool) {
	if raw == "" || len(raw) > 5 {
		return 0, false
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, false
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func validHostname(host string) bool {
	if len(host) < 1 || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for index := 0; index < len(label); index++ {
			character := label[index]
			isLetter := (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
			isDigit := character >= '0' && character <= '9'
			if !isLetter && !isDigit && character != '-' {
				return false
			}
			if !isDigit {
				allNumeric = false
			}
		}
	}
	return !allNumeric
}
