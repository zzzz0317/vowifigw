// Avoid visually ambiguous characters so the generated SIP password is easy to
// enter on a phone/desktop SIP client.
const SIP_PASSWORD_ALPHABET =
  'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';

export function generateRandomSIPPassword(length = 20): string {
  if (!Number.isInteger(length) || length < 12 || length > 128) {
    throw new Error('SIP password length must be an integer between 12 and 128');
  }
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('Secure random number generation is unavailable in this browser');
  }

  const alphabet = SIP_PASSWORD_ALPHABET;
  // Rejection sampling avoids modulo bias: accept only bytes below the largest
  // multiple of the alphabet size.
  const limit = 256 - (256 % alphabet.length);
  const buffer = new Uint8Array(Math.max(32, length * 2));
  let password = '';
  while (password.length < length) {
    cryptoObj.getRandomValues(buffer);
    for (const value of buffer) {
      if (value >= limit) continue;
      password += alphabet[value % alphabet.length];
      if (password.length === length) break;
    }
  }
  return password;
}

export function generateRandomRSSToken(byteLength = 16): string {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('Secure random number generation is unavailable in this browser');
  }
  const bytes = new Uint8Array(byteLength);
  cryptoObj.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
