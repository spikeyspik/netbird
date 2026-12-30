package amneziawg

import (
	"bytes"
	"encoding/base64"
	"math"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mapLookup(env map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		val, ok := env[key]
		return val, ok
	}
}

func TestParseEnv_Empty(t *testing.T) {
	got, err := ParseEnv(mapLookup(nil))
	require.NoError(t, err)
	if !got.IsEmpty() {
		t.Errorf("ParseEnv(nil).IsEmpty() = false, want true; got %+v", got)
	}
	if diff := cmp.Diff(StoreStruct{}, got); diff != "" {
		t.Errorf("ParseEnv(nil) mismatch (-want +got):\n%s", diff)
	}
}

func TestParseEnv_FullAWG31(t *testing.T) {
	keyBytes := bytes.Repeat([]byte{0xab}, 32)
	keyB64 := base64.StdEncoding.EncodeToString(keyBytes)

	env := map[string]string{
		envAmneziaJc:                     "5",
		envAmneziaJmin:                   "40",
		envAmneziaJmax:                   "120",
		envAmneziaS1:                     "24",
		envAmneziaS2:                     "32",
		envAmneziaS3:                     "16",
		envAmneziaS4:                     "20",
		envAmneziaH1:                     "100000",
		envAmneziaH2:                     "200000-300000",
		envAmneziaH3:                     "3000000000-4000000000",
		envAmneziaH4:                     "4294967295",
		envAmneziaI1:                     "<b 0x112233>",
		envAmneziaI2:                     "<r 16>",
		envAmneziaI3:                     "<b 0xdeadbeef>",
		envAmneziaI4:                     "<t>",
		envAmneziaI5:                     "<rc 8>",
		envAmneziaRekeyAfterTime:         "120-180",
		envAmneziaRekeyTimeout:           "5-10",
		envAmneziaRejectAfterTime:        "180",
		envAmneziaKeepaliveTimeout:       "10-15",
		envAmneziaMaxHandshakeAttempts:   "18-22",
		envAmneziaContentPaddingAddition: "16-64",
		envAmneziaHeaderProtectionKey:    keyB64,
		envAmneziaRandomTrailers:         "true",
		envAmneziaDisableCookies:         "true",
	}

	got, err := ParseEnv(mapLookup(env))
	require.NoError(t, err)
	want := StoreStruct{
		Jc:                        5,
		Jmin:                      40,
		Jmax:                      120,
		S1:                        24,
		S2:                        32,
		S3:                        16,
		S4:                        20,
		H1Min:                     100000,
		H1Max:                     100000,
		H2Min:                     200000,
		H2Max:                     300000,
		H3Min:                     3000000000,
		H3Max:                     4000000000,
		H4Min:                     4294967295,
		H4Max:                     4294967295,
		I1:                        "<b 0x112233>",
		I2:                        "<r 16>",
		I3:                        "<b 0xdeadbeef>",
		I4:                        "<t>",
		I5:                        "<rc 8>",
		RekeyAfterTimeMin:         120,
		RekeyAfterTimeMax:         180,
		RekeyTimeoutMin:           5,
		RekeyTimeoutMax:           10,
		RejectAfterTimeMin:        180,
		RejectAfterTimeMax:        180,
		KeepaliveTimeoutMin:       10,
		KeepaliveTimeoutMax:       15,
		MaxHandshakeAttemptsMin:   18,
		MaxHandshakeAttemptsMax:   22,
		ContentPaddingAdditionMin: 16,
		ContentPaddingAdditionMax: 64,
		HeaderProtectionKey:       keyBytes,
		RandomTrailers:            true,
		DisableCookies:            true,
	}

	if got.IsEmpty() {
		t.Errorf("ParseEnv(full).IsEmpty() = true, want false")
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ParseEnv(full) mismatch (-want +got):\n%s", diff)
	}
	if err := got.Validate(); err != nil {
		t.Errorf("ParseEnv(full).Validate() error = %v, want nil", err)
	}
}

func TestParseEnv_InvalidSettings(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{envAmneziaJc, "bad"},
		{envAmneziaJmin, "12.5"},
		{envAmneziaJmax, "2147483648"},
		{envAmneziaS1, "-1"},
		{envAmneziaS3, "-1"},
		{envAmneziaS4, "4294967296"},
		{envAmneziaH1, "bad-100"},
		{envAmneziaH2, "10-bad"},
		{envAmneziaH3, "500-100"},
		{envAmneziaRekeyTimeout, "1-2-3"},
		{envAmneziaContentPaddingAddition, "0-4294967296"},
		{envAmneziaHeaderProtectionKey, "not-base64"},
		{envAmneziaHeaderProtectionKey, base64.StdEncoding.EncodeToString([]byte("short"))},
		{envAmneziaHeaderProtectionKey, base64.StdEncoding.EncodeToString(make([]byte, 32))},
		{envAmneziaRandomTrailers, "maybe"},
		{envAmneziaDisableCookies, "yes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseEnv(mapLookup(map[string]string{tc.name: tc.value}))
			require.ErrorContains(t, err, tc.name)
			if tc.name == envAmneziaHeaderProtectionKey {
				assert.NotContains(t, err.Error(), tc.value, "key material must stay out of errors")
			}
		})
	}
}

func TestParseEnv_PacketTemplates(t *testing.T) {
	for _, valid := range []string{"", "<r 16>", "<b 0x0102><t>", "<rc 8> <rd 4>", "<d><ds><dz 2>"} {
		cfg, err := ParseEnv(mapLookup(map[string]string{envAmneziaI1: valid}))
		require.NoError(t, err)
		assert.Equal(t, valid, cfg.I1, "preserve the original packet template")
	}
	for _, tc := range []struct{ name, value string }{
		{envAmneziaI1, "<r not-a-number>"}, {envAmneziaI2, "<r -1>"},
		{envAmneziaI3, "<t><b 0x1>"}, {envAmneziaI4, "<unknown>"},
		{envAmneziaI5, "<"}, {envAmneziaI1, "<>"}, {envAmneziaI2, "<b>"},
		{envAmneziaI3, "<t>\n"}, {envAmneziaI4, "<r 1>\r<t>"},
	} {
		_, err := ParseEnv(mapLookup(map[string]string{tc.name: tc.value}))
		assert.ErrorContains(t, err, tc.name, "reject invalid template %q", tc.value)
	}
}

func TestStoreStruct_IsEmptySingleField(t *testing.T) {
	key := bytes.Repeat([]byte{0x01}, 32)

	tests := []struct {
		name string
		cfg  StoreStruct
	}{
		{name: "Jc", cfg: StoreStruct{Jc: 1}},
		{name: "Jmin", cfg: StoreStruct{Jmin: 1}},
		{name: "Jmax", cfg: StoreStruct{Jmax: 1}},
		{name: "S1", cfg: StoreStruct{S1: 1}},
		{name: "S2", cfg: StoreStruct{S2: 1}},
		{name: "S3", cfg: StoreStruct{S3: 1}},
		{name: "S4", cfg: StoreStruct{S4: 1}},
		{name: "H1Min", cfg: StoreStruct{H1Min: 1}},
		{name: "H1Max", cfg: StoreStruct{H1Max: 1}},
		{name: "I1", cfg: StoreStruct{I1: "<b 0xdeadbeef>"}},
		{name: "I5", cfg: StoreStruct{I5: "<t>"}},
		{name: "RekeyAfterTimeMin", cfg: StoreStruct{RekeyAfterTimeMin: 60}},
		{name: "ContentPaddingAdditionMax", cfg: StoreStruct{ContentPaddingAdditionMax: 32}},
		{name: "HeaderProtectionKey", cfg: StoreStruct{HeaderProtectionKey: key}},
		{name: "RandomTrailers", cfg: StoreStruct{RandomTrailers: true}},
		{name: "DisableCookies", cfg: StoreStruct{DisableCookies: true}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.cfg.IsEmpty() {
				t.Errorf("(%+v).IsEmpty() = true, want false", tt.cfg)
			}
		})
	}
}

func TestStoreStruct_Validate(t *testing.T) {
	validKey := bytes.Repeat([]byte{0x42}, 32)

	t.Run("valid configurations", func(t *testing.T) {
		validCases := []struct {
			name string
			cfg  StoreStruct
		}{
			{
				name: "empty config",
				cfg:  StoreStruct{},
			},
			{
				name: "jc zero ignores jmin > jmax",
				cfg: StoreStruct{
					Jc:   0,
					Jmin: 100,
					Jmax: 20,
					S1:   16,
				},
			},
			{
				name: "disjoint custom H1 and default H2..H4",
				cfg: StoreStruct{
					H1Min: 100,
					H1Max: 200,
				},
			},
			{
				name: "zero-based content padding range",
				cfg: StoreStruct{
					ContentPaddingAdditionMin: 0,
					ContentPaddingAdditionMax: 64,
				},
			},
			{
				name: "header protection key with S1..S4 at minimum 12",
				cfg: StoreStruct{
					S1:                  12,
					S2:                  12,
					S3:                  12,
					S4:                  12,
					HeaderProtectionKey: validKey,
				},
			},
		}

		for _, tt := range validCases {
			t.Run(tt.name, func(t *testing.T) {
				if err := tt.cfg.Validate(); err != nil {
					t.Errorf("Validate() error = %v, want nil", err)
				}
			})
		}
	})

	t.Run("invalid configurations", func(t *testing.T) {
		invalidCases := []struct {
			name        string
			cfg         StoreStruct
			wantSubstrs []string
		}{
			{
				name: "JC > 0 with Jmin > Jmax",
				cfg: StoreStruct{
					Jc:   3,
					Jmin: 120,
					Jmax: 40,
				},
				wantSubstrs: []string{envAmneziaJmin, envAmneziaJmax},
			},
			{
				name: "oversized S1 above uint16",
				cfg: StoreStruct{
					S1: math.MaxUint16 + 1,
				},
				wantSubstrs: []string{envAmneziaS1},
			},
			{
				name: "oversized S2 above safe limit",
				cfg: StoreStruct{
					S2: maxPaddingResponse + 1,
				},
				wantSubstrs: []string{envAmneziaS2},
			},
			{
				name: "oversized S3 above uint16",
				cfg: StoreStruct{
					S3: math.MaxUint16 + 1,
				},
				wantSubstrs: []string{envAmneziaS3},
			},
			{
				name: "oversized S4 above safe transport padding limit",
				cfg: StoreStruct{
					S4: maxPaddingTransport + 1,
				},
				wantSubstrs: []string{envAmneziaS4},
			},
			{
				name: "overlapping explicit H1 and H2 ranges",
				cfg: StoreStruct{
					H1Min: 100,
					H1Max: 200,
					H2Min: 200,
					H2Max: 300,
				},
				wantSubstrs: []string{envAmneziaH1, envAmneziaH2, "overlap"},
			},
			{
				name: "H1 range overlaps default H2 (2)",
				cfg: StoreStruct{
					H1Min: 1,
					H1Max: 10,
				},
				wantSubstrs: []string{envAmneziaH1, envAmneziaH2, "overlap"},
			},
			{
				name: "H4 zero-based range overlaps default H1 (1)",
				cfg: StoreStruct{
					H4Min: 0,
					H4Max: 64,
				},
				wantSubstrs: []string{envAmneziaH1, envAmneziaH4, "overlap"},
			},
			{
				name: "header protection key with S1 < 12",
				cfg: StoreStruct{
					S1:                  11,
					S2:                  12,
					S3:                  12,
					S4:                  12,
					HeaderProtectionKey: validKey,
				},
				wantSubstrs: []string{envAmneziaS1, envAmneziaHeaderProtectionKey},
			},
			{
				name: "header protection key with S2 < 12",
				cfg: StoreStruct{
					S1:                  12,
					S2:                  0,
					S3:                  12,
					S4:                  12,
					HeaderProtectionKey: validKey,
				},
				wantSubstrs: []string{envAmneziaS2, envAmneziaHeaderProtectionKey},
			},
			{
				name: "header protection key with S3 < 12",
				cfg: StoreStruct{
					S1:                  12,
					S2:                  12,
					S3:                  8,
					S4:                  12,
					HeaderProtectionKey: validKey,
				},
				wantSubstrs: []string{envAmneziaS3, envAmneziaHeaderProtectionKey},
			},
			{
				name: "header protection key with S4 < 12",
				cfg: StoreStruct{
					S1:                  12,
					S2:                  12,
					S3:                  12,
					S4:                  4,
					HeaderProtectionKey: validKey,
				},
				wantSubstrs: []string{envAmneziaS4, envAmneziaHeaderProtectionKey},
			},
		}

		for _, tt := range invalidCases {
			t.Run(tt.name, func(t *testing.T) {
				err := tt.cfg.Validate()
				if err == nil {
					t.Fatalf("Validate() = nil, want error containing %v", tt.wantSubstrs)
				}
				for _, substr := range tt.wantSubstrs {
					if !strings.Contains(err.Error(), substr) {
						t.Errorf("Validate() error = %q, want substring %q", err.Error(), substr)
					}
				}
			})
		}
	})
}

func TestParseEnv_InvalidRange(t *testing.T) {
	_, err := ParseEnv(mapLookup(map[string]string{
		envAmneziaJc: "4", envAmneziaJmin: "200", envAmneziaJmax: "100",
	}))
	assert.ErrorContains(t, err, envAmneziaJmin)
}
