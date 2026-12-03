import { createHmac, randomBytes } from 'node:crypto';

export function mintOpaqueToken() {
  return randomBytes(32).toString('hex');
}

export function webhookMac(secret, body) {
  return createHmac('sha256', secret).update(body).digest('hex');
}
