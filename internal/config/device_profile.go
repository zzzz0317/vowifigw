package config

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	TACAppleIPhone      = "35806614"
	UAAppleIPhone       = "iOS/26.6 iPhone"
	TACGooglePixel8     = "35103026"
	UAGooglePixel8      = "Pixel 8/UD1A.231105.004 (Android 14) IMS/1.0"
	DefaultSIPUserAgent = UAAppleIPhone
)

// DevicePreset maps a 3GPP 8-digit TAC prefix to its matching IMS SIP User-Agent.
type DevicePreset struct {
	TAC       string
	UserAgent string
}

// DeviceProfile represents a generated 15-digit IMEI and its matching User-Agent.
type DeviceProfile struct {
	TAC       string
	IMEI      string
	UserAgent string
}

// SupportedDevicePresets lists the allowed TAC-to-User-Agent pairs for random generation.
var SupportedDevicePresets = []DevicePreset{
	{TAC: TACAppleIPhone, UserAgent: UAAppleIPhone},
	{TAC: TACGooglePixel8, UserAgent: UAGooglePixel8},
}

// ComputeIMEICheckDigit computes the 3GPP TS 23.003 Annex B Luhn check digit for a 14-digit IMEI prefix.
func ComputeIMEICheckDigit(imei14 string) (byte, error) {
	if len(imei14) != 14 {
		return 0, fmt.Errorf("imei prefix must be 14 digits, got %d", len(imei14))
	}
	sum := 0
	for i := 0; i < 14; i++ {
		ch := imei14[i]
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("imei prefix contains non-digit character %q at index %d", ch, i)
		}
		d := int(ch - '0')
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return byte('0' + (10-(sum%10))%10), nil
}

// ValidateIMEILuhn returns true if imei is 15 ASCII digits and passes the Luhn check digit.
func ValidateIMEILuhn(imei string) bool {
	if len(imei) != 15 {
		return false
	}
	check, err := ComputeIMEICheckDigit(imei[:14])
	if err != nil {
		return false
	}
	return imei[14] == check
}

// GenerateIMEIWithTAC generates a random Luhn-valid 15-digit IMEI starting with the given 8-digit TAC.
func GenerateIMEIWithTAC(tac string) (string, error) {
	cleanTAC := DigitsOnly(tac)
	if len(cleanTAC) != 8 {
		return "", fmt.Errorf("tac must be 8 digits, got %q", tac)
	}
	var snrVal int64
	if n, err := rand.Int(rand.Reader, big.NewInt(999999)); err == nil {
		snrVal = n.Int64() + 1
	} else {
		snrVal = (time.Now().UnixNano() % 999999) + 1
		if snrVal < 1 {
			snrVal += 999999
		}
	}
	imei14 := fmt.Sprintf("%s%06d", cleanTAC, snrVal)
	check, err := ComputeIMEICheckDigit(imei14)
	if err != nil {
		return "", err
	}
	return imei14 + string(check), nil
}

// GenerateRandomDeviceProfile picks a preset uniformly at random and generates a matching Luhn-valid IMEI and User-Agent.
func GenerateRandomDeviceProfile() DeviceProfile {
	idx := 0
	if len(SupportedDevicePresets) > 1 {
		if n, err := rand.Int(rand.Reader, big.NewInt(int64(len(SupportedDevicePresets)))); err == nil {
			idx = int(n.Int64())
		} else {
			idx = int(time.Now().UnixNano() % int64(len(SupportedDevicePresets)))
			if idx < 0 {
				idx = -idx
			}
		}
	}
	preset := SupportedDevicePresets[idx]
	imei, err := GenerateIMEIWithTAC(preset.TAC)
	if err != nil {
		panic(fmt.Sprintf("config: invalid built-in device preset TAC %q: %v", preset.TAC, err))
	}
	return DeviceProfile{
		TAC:       preset.TAC,
		IMEI:      imei,
		UserAgent: preset.UserAgent,
	}
}

// ResolveUserAgent returns lineUA if non-empty, otherwise globalDefaultUA if non-empty, otherwise DefaultSIPUserAgent.
func ResolveUserAgent(lineUA, globalDefaultUA string) string {
	if ua := strings.TrimSpace(lineUA); ua != "" {
		return ua
	}
	if ua := strings.TrimSpace(globalDefaultUA); ua != "" {
		return ua
	}
	return DefaultSIPUserAgent
}
