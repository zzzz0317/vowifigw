export interface DeviceProfilePreset {
  tac: string;
  userAgent: string;
  label: string;
}

export const DEVICE_PROFILE_PRESETS: DeviceProfilePreset[] = [
  {
    tac: '35806614',
    userAgent: 'iOS/26.6 iPhone',
    label: 'iPhone (iOS 26.6)',
  },
  {
    tac: '35103026',
    userAgent: 'Pixel 8/UD1A.231105.004 (Android 14) IMS/1.0',
    label: 'Pixel 8 (Android 14)',
  },
];

export const DEFAULT_SIP_USER_AGENT = DEVICE_PROFILE_PRESETS[0].userAgent;

export function computeIMEICheckDigit(imei14: string): string {
  if (!/^\d{14}$/.test(imei14)) {
    throw new Error(`Expected 14 digits for IMEI prefix, got "${imei14}"`);
  }
  let sum = 0;
  for (let i = 0; i < 14; i++) {
    let d = imei14.charCodeAt(i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return String((10 - (sum % 10)) % 10);
}

export function generateRandomDeviceProfile(): { imei: string; user_agent: string } {
  const arr = new Uint32Array(2);
  window.crypto.getRandomValues(arr);
  const preset = DEVICE_PROFILE_PRESETS[arr[0] % DEVICE_PROFILE_PRESETS.length];
  const snr = String((arr[1] % 999999) + 1).padStart(6, '0');
  const imei14 = `${preset.tac}${snr}`;
  return {
    imei: `${imei14}${computeIMEICheckDigit(imei14)}`,
    user_agent: preset.userAgent,
  };
}
