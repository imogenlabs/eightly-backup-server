// Recovery key parsing and zero-knowledge confirmation proof (EBS-240).
// Matches internal/chunkfmt/recoverykey.go (ParseRecoveryKey) and
// internal/backup/recovery_confirm.go (RecoveryKeyConfirmMAC) so the browser
// proves possession of the recovery key without ever sending it to the server.

const RECOVERY_KEY_LINE = /^[ \t]*([0-9a-fA-F]{64})[ \t]*$/m;
const SEAL_RECOVERY_KEY_HEADER = 'Eight.ly Backup sealing recovery key';
const CONFIRM_DOMAIN = 'ebs-recovery-key-confirm-v1';

export function parseRecoveryKey(text: string): Uint8Array {
  const normalized = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  if (normalized.split('\n').some((line) => line.replace(/^\uFEFF/, '').trim() === SEAL_RECOVERY_KEY_HEADER)) {
    throw new Error('This is a sealing recovery key, not a datastore recovery key.');
  }
  const match = RECOVERY_KEY_LINE.exec(normalized);
  if (!match) {
    throw new Error('No recovery key found: expected 64 hexadecimal characters on a line of their own.');
  }
  const hex = match[1].toLowerCase();
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function decodeBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

// Computes base64(HMAC-SHA256(keyBytes, "ebs-recovery-key-confirm-v1" || datastoreName || 0x00 || challengeBytes))
// using WebCrypto so the key never leaves the browser.
export async function computeRecoveryKeyConfirmMac(
  keyBytes: Uint8Array,
  datastoreName: string,
  challengeBase64: string,
): Promise<string> {
  if (keyBytes.length !== 32) {
    throw new Error('Recovery key must be 32 bytes.');
  }
  const challengeBytes = decodeBase64(challengeBase64);
  const encoder = new TextEncoder();
  const domainBytes = encoder.encode(CONFIRM_DOMAIN);
  const nameBytes = encoder.encode(datastoreName);

  const message = new Uint8Array(domainBytes.length + nameBytes.length + 1 + challengeBytes.length);
  let offset = 0;
  message.set(domainBytes, offset);
  offset += domainBytes.length;
  message.set(nameBytes, offset);
  offset += nameBytes.length;
  message[offset] = 0x00;
  offset += 1;
  message.set(challengeBytes, offset);

  const keyCopy = new Uint8Array(keyBytes);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyCopy,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, message);
  return encodeBase64(new Uint8Array(signature));
}
