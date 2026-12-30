package amneziawg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	// Backend protocol constants matching amneziawg-go/v3/device.
	defaultHeaderInit      uint32 = 1
	defaultHeaderResponse  uint32 = 2
	defaultHeaderCookie    uint32 = 3
	defaultHeaderTransport uint32 = 4

	headerCipherNonceSize = 12

	messageInitiationSize  = 148
	messageResponseSize    = 92
	messageCookieReplySize = 64
	messageTransportSize   = 32

	maxPaddingInit      = math.MaxUint16 - messageInitiationSize
	maxPaddingResponse  = math.MaxUint16 - messageResponseSize
	maxPaddingCookie    = math.MaxUint16 - messageCookieReplySize
	maxPaddingTransport = math.MaxUint16 - messageTransportSize - 1
)

const (
	envAmneziaJc                     = "NETBIRD_AMNEZIA_JC"
	envAmneziaJmin                   = "NETBIRD_AMNEZIA_JMIN"
	envAmneziaJmax                   = "NETBIRD_AMNEZIA_JMAX"
	envAmneziaS1                     = "NETBIRD_AMNEZIA_S1"
	envAmneziaS2                     = "NETBIRD_AMNEZIA_S2"
	envAmneziaS3                     = "NETBIRD_AMNEZIA_S3"
	envAmneziaS4                     = "NETBIRD_AMNEZIA_S4"
	envAmneziaH1                     = "NETBIRD_AMNEZIA_H1"
	envAmneziaH2                     = "NETBIRD_AMNEZIA_H2"
	envAmneziaH3                     = "NETBIRD_AMNEZIA_H3"
	envAmneziaH4                     = "NETBIRD_AMNEZIA_H4"
	envAmneziaI1                     = "NETBIRD_AMNEZIA_I1"
	envAmneziaI2                     = "NETBIRD_AMNEZIA_I2"
	envAmneziaI3                     = "NETBIRD_AMNEZIA_I3"
	envAmneziaI4                     = "NETBIRD_AMNEZIA_I4"
	envAmneziaI5                     = "NETBIRD_AMNEZIA_I5"
	envAmneziaRekeyAfterTime         = "NETBIRD_AMNEZIA_REKEY_AFTER_TIME"
	envAmneziaRekeyTimeout           = "NETBIRD_AMNEZIA_REKEY_TIMEOUT"
	envAmneziaRejectAfterTime        = "NETBIRD_AMNEZIA_REJECT_AFTER_TIME"
	envAmneziaKeepaliveTimeout       = "NETBIRD_AMNEZIA_KEEPALIVE_TIMEOUT"
	envAmneziaMaxHandshakeAttempts   = "NETBIRD_AMNEZIA_MAX_HANDSHAKE_ATTEMPTS"
	envAmneziaContentPaddingAddition = "NETBIRD_AMNEZIA_CONTENT_PADDING_ADDITION"
	envAmneziaHeaderProtectionKey    = "NETBIRD_AMNEZIA_HEADER_PROTECTION_KEY"
	envAmneziaRandomTrailers         = "NETBIRD_AMNEZIA_RANDOM_TRAILERS"
	envAmneziaDisableCookies         = "NETBIRD_AMNEZIA_DISABLE_COOKIES"
)

// StoreStruct holds AmneziaWG 3.1 obfuscation parameters loaded from environment variables.
type StoreStruct struct {
	Jc                        int32
	Jmin                      int32
	Jmax                      int32
	S1                        int32
	S2                        int32
	S3                        uint32
	S4                        uint32
	H1Min                     uint32
	H1Max                     uint32
	H2Min                     uint32
	H2Max                     uint32
	H3Min                     uint32
	H3Max                     uint32
	H4Min                     uint32
	H4Max                     uint32
	I1                        string
	I2                        string
	I3                        string
	I4                        string
	I5                        string
	RekeyAfterTimeMin         uint32
	RekeyAfterTimeMax         uint32
	RekeyTimeoutMin           uint32
	RekeyTimeoutMax           uint32
	RejectAfterTimeMin        uint32
	RejectAfterTimeMax        uint32
	KeepaliveTimeoutMin       uint32
	KeepaliveTimeoutMax       uint32
	MaxHandshakeAttemptsMin   uint32
	MaxHandshakeAttemptsMax   uint32
	ContentPaddingAdditionMin uint32
	ContentPaddingAdditionMax uint32
	HeaderProtectionKey       []byte
	RandomTrailers            bool
	DisableCookies            bool
}

// ParseEnv reads and validates the AmneziaWG settings before serving any peers.
func ParseEnv(lookup func(string) (string, bool)) (StoreStruct, error) {
	var parseErr error
	get := func(name string) string {
		if parseErr != nil {
			return ""
		}
		val, _ := lookup(name)
		return val
	}
	number := func(name string, bits int) uint32 {
		val := get(name)
		if val == "" {
			return 0
		}
		n, err := strconv.ParseUint(val, 10, bits)
		if err != nil {
			parseErr = fmt.Errorf("%s: %w", name, err)
		}
		return uint32(n)
	}
	numberRange := func(name string) (uint32, uint32) {
		val := get(name)
		if val == "" {
			return 0, 0
		}
		left, right, found := strings.Cut(val, "-")
		if !found {
			right = left
		}
		lo, loErr := strconv.ParseUint(left, 10, 32)
		hi, hiErr := strconv.ParseUint(right, 10, 32)
		if loErr != nil || hiErr != nil || lo > hi {
			parseErr = fmt.Errorf("%s: invalid range", name)
		}
		return uint32(lo), uint32(hi)
	}
	boolean := func(name string) bool {
		val := get(name)
		if val == "" {
			return false
		}
		b, err := strconv.ParseBool(val)
		if err != nil {
			parseErr = fmt.Errorf("%s: %w", name, err)
		}
		return b
	}

	s := StoreStruct{
		Jc:             int32(number(envAmneziaJc, 31)),
		Jmin:           int32(number(envAmneziaJmin, 31)),
		Jmax:           int32(number(envAmneziaJmax, 31)),
		S1:             int32(number(envAmneziaS1, 31)),
		S2:             int32(number(envAmneziaS2, 31)),
		S3:             number(envAmneziaS3, 32),
		S4:             number(envAmneziaS4, 32),
		I1:             get(envAmneziaI1),
		I2:             get(envAmneziaI2),
		I3:             get(envAmneziaI3),
		I4:             get(envAmneziaI4),
		I5:             get(envAmneziaI5),
		RandomTrailers: boolean(envAmneziaRandomTrailers),
		DisableCookies: boolean(envAmneziaDisableCookies),
	}

	s.H1Min, s.H1Max = numberRange(envAmneziaH1)
	s.H2Min, s.H2Max = numberRange(envAmneziaH2)
	s.H3Min, s.H3Max = numberRange(envAmneziaH3)
	s.H4Min, s.H4Max = numberRange(envAmneziaH4)
	s.RekeyAfterTimeMin, s.RekeyAfterTimeMax = numberRange(envAmneziaRekeyAfterTime)
	s.RekeyTimeoutMin, s.RekeyTimeoutMax = numberRange(envAmneziaRekeyTimeout)
	s.RejectAfterTimeMin, s.RejectAfterTimeMax = numberRange(envAmneziaRejectAfterTime)
	s.KeepaliveTimeoutMin, s.KeepaliveTimeoutMax = numberRange(envAmneziaKeepaliveTimeout)
	s.MaxHandshakeAttemptsMin, s.MaxHandshakeAttemptsMax = numberRange(envAmneziaMaxHandshakeAttempts)
	s.ContentPaddingAdditionMin, s.ContentPaddingAdditionMax = numberRange(envAmneziaContentPaddingAddition)
	if parseErr != nil {
		return StoreStruct{}, parseErr
	}
	if val := get(envAmneziaHeaderProtectionKey); val != "" {
		key, err := base64.StdEncoding.DecodeString(val)
		if err != nil || len(key) != 32 || isZeroKey(key) {
			return StoreStruct{}, fmt.Errorf("%s must encode a nonzero 32-byte key in base64", envAmneziaHeaderProtectionKey)
		}
		s.HeaderProtectionKey = key
	}
	if err := s.Validate(); err != nil {
		return StoreStruct{}, err
	}
	return s, nil
}

// IsEmpty reports whether all AmneziaWG parameters are unset or zero.
func (s StoreStruct) IsEmpty() bool {
	return s.Jc == 0 &&
		s.Jmin == 0 &&
		s.Jmax == 0 &&
		s.S1 == 0 &&
		s.S2 == 0 &&
		s.S3 == 0 &&
		s.S4 == 0 &&
		s.H1Min == 0 &&
		s.H1Max == 0 &&
		s.H2Min == 0 &&
		s.H2Max == 0 &&
		s.H3Min == 0 &&
		s.H3Max == 0 &&
		s.H4Min == 0 &&
		s.H4Max == 0 &&
		s.I1 == "" &&
		s.I2 == "" &&
		s.I3 == "" &&
		s.I4 == "" &&
		s.I5 == "" &&
		s.RekeyAfterTimeMin == 0 &&
		s.RekeyAfterTimeMax == 0 &&
		s.RekeyTimeoutMin == 0 &&
		s.RekeyTimeoutMax == 0 &&
		s.RejectAfterTimeMin == 0 &&
		s.RejectAfterTimeMax == 0 &&
		s.KeepaliveTimeoutMin == 0 &&
		s.KeepaliveTimeoutMax == 0 &&
		s.MaxHandshakeAttemptsMin == 0 &&
		s.MaxHandshakeAttemptsMax == 0 &&
		s.ContentPaddingAdditionMin == 0 &&
		s.ContentPaddingAdditionMax == 0 &&
		isZeroKey(s.HeaderProtectionKey) &&
		!s.RandomTrailers &&
		!s.DisableCookies
}

type resolvedRange struct {
	name     string
	min, max uint32
}

// Validate checks s against amneziawg-go backend constraints so invalid configurations
// are rejected before being distributed to clients.
func (s StoreStruct) Validate() error {
	if s.IsEmpty() {
		return nil
	}

	validators := []func() error{
		s.validateJunk,
		s.validatePaddings,
		s.validateHeaders,
		s.validateTemplates,
		s.validateRanges,
		s.validateHeaderProtection,
	}
	for _, validate := range validators {
		if err := validate(); err != nil {
			return err
		}
	}
	return nil
}

func (s StoreStruct) validateTemplates() error {
	for i, template := range [...]string{s.I1, s.I2, s.I3, s.I4, s.I5} {
		if !validTemplate(template) {
			return fmt.Errorf("NETBIRD_AMNEZIA_I%d: invalid packet template", i+1)
		}
	}
	return nil
}

// The backend's newObfChain parser is private. Check its tags before sending
// a template that would prevent clients from starting their interface.
func validTemplate(template string) bool {
	if strings.ContainsAny(template, "\r\n") {
		return false
	}
	for template != "" {
		_, rest, found := strings.Cut(template, "<")
		if !found {
			return true
		}
		tag, rest, closed := strings.Cut(rest, ">")
		fields := strings.Fields(tag)
		if !closed || len(fields) == 0 {
			return false
		}
		var arg string
		if len(fields) > 1 {
			arg = fields[1]
		}
		switch fields[0] {
		case "b":
			if b, err := hex.DecodeString(strings.TrimPrefix(arg, "0x")); err != nil || len(b) == 0 {
				return false
			}
		case "r", "rc", "rd", "dz":
			if n, err := strconv.Atoi(arg); err != nil || n < 0 {
				return false
			}
		case "d", "ds", "t":
		default:
			return false
		}
		template = rest
	}
	return true
}

func (s StoreStruct) validateJunk() error {
	if s.Jc < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaJc, s.Jc)
	}
	if s.Jmin < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaJmin, s.Jmin)
	}
	if s.Jmax < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaJmax, s.Jmax)
	}
	if s.Jc > 0 && s.Jmin > s.Jmax {
		return fmt.Errorf("%s (%d) must not be greater than %s (%d)", envAmneziaJmin, s.Jmin, envAmneziaJmax, s.Jmax)
	}
	return nil
}

func (s StoreStruct) validatePaddings() error {
	if s.S1 < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaS1, s.S1)
	}
	if s.S2 < 0 {
		return fmt.Errorf("%s (%d) must not be negative", envAmneziaS2, s.S2)
	}
	checks := []struct {
		name string
		val  uint32
		max  uint32
	}{
		{envAmneziaS1, uint32(s.S1), maxPaddingInit},
		{envAmneziaS2, uint32(s.S2), maxPaddingResponse},
		{envAmneziaS3, s.S3, maxPaddingCookie},
		{envAmneziaS4, s.S4, maxPaddingTransport},
	}
	for _, c := range checks {
		if c.val > c.max {
			return fmt.Errorf("%s (%d) exceeds maximum safe padding (%d)", c.name, c.val, c.max)
		}
	}
	return nil
}

func (s StoreStruct) validateHeaders() error {
	headerSpecs := []struct {
		name       string
		min, max   uint32
		defaultVal uint32
	}{
		{envAmneziaH1, s.H1Min, s.H1Max, defaultHeaderInit},
		{envAmneziaH2, s.H2Min, s.H2Max, defaultHeaderResponse},
		{envAmneziaH3, s.H3Min, s.H3Max, defaultHeaderCookie},
		{envAmneziaH4, s.H4Min, s.H4Max, defaultHeaderTransport},
	}

	headers := make([]resolvedRange, len(headerSpecs))
	for i, h := range headerSpecs {
		r, err := resolveHeaderRange(h.name, h.min, h.max, h.defaultVal)
		if err != nil {
			return err
		}
		headers[i] = r
	}
	return checkHeaderOverlap(headers)
}

func resolveHeaderRange(name string, minVal, maxVal, defaultVal uint32) (resolvedRange, error) {
	if maxVal > 0 && minVal > maxVal {
		return resolvedRange{}, fmt.Errorf("%s range min (%d) must not be greater than max (%d)", name, minVal, maxVal)
	}
	if minVal == 0 && maxVal == 0 {
		return resolvedRange{name: name, min: defaultVal, max: defaultVal}, nil
	}
	if maxVal == 0 {
		return resolvedRange{name: name, min: minVal, max: minVal}, nil
	}
	return resolvedRange{name: name, min: minVal, max: maxVal}, nil
}

func checkHeaderOverlap(headers []resolvedRange) error {
	for i := 0; i < len(headers); i++ {
		for j := i + 1; j < len(headers); j++ {
			a, b := headers[i], headers[j]
			if a.min <= b.max && b.min <= a.max {
				return fmt.Errorf("header ranges %s (%d-%d) and %s (%d-%d) must not overlap", a.name, a.min, a.max, b.name, b.min, b.max)
			}
		}
	}
	return nil
}

func (s StoreStruct) validateRanges() error {
	ranges := []resolvedRange{
		{envAmneziaRekeyAfterTime, s.RekeyAfterTimeMin, s.RekeyAfterTimeMax},
		{envAmneziaRekeyTimeout, s.RekeyTimeoutMin, s.RekeyTimeoutMax},
		{envAmneziaRejectAfterTime, s.RejectAfterTimeMin, s.RejectAfterTimeMax},
		{envAmneziaKeepaliveTimeout, s.KeepaliveTimeoutMin, s.KeepaliveTimeoutMax},
		{envAmneziaMaxHandshakeAttempts, s.MaxHandshakeAttemptsMin, s.MaxHandshakeAttemptsMax},
		{envAmneziaContentPaddingAddition, s.ContentPaddingAdditionMin, s.ContentPaddingAdditionMax},
	}
	for _, r := range ranges {
		if r.max > 0 && r.min > r.max {
			return fmt.Errorf("%s range min (%d) must not be greater than max (%d)", r.name, r.min, r.max)
		}
	}
	return nil
}

func (s StoreStruct) validateHeaderProtection() error {
	if len(s.HeaderProtectionKey) != 0 && len(s.HeaderProtectionKey) != 32 {
		return fmt.Errorf("%s must be 32 bytes, got %d", envAmneziaHeaderProtectionKey, len(s.HeaderProtectionKey))
	}
	if isZeroKey(s.HeaderProtectionKey) {
		return nil
	}
	paddings := []struct {
		name string
		val  uint32
	}{
		{envAmneziaS1, uint32(s.S1)},
		{envAmneziaS2, uint32(s.S2)},
		{envAmneziaS3, s.S3},
		{envAmneziaS4, s.S4},
	}
	for _, p := range paddings {
		if p.val < headerCipherNonceSize {
			return fmt.Errorf("%s (%d) must be at least %d when %s is set", p.name, p.val, headerCipherNonceSize, envAmneziaHeaderProtectionKey)
		}
	}
	return nil
}

func isZeroKey(key []byte) bool {
	for _, b := range key {
		if b != 0 {
			return false
		}
	}
	return true
}
