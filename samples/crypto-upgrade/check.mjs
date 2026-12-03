import { exportJWK, generateKeyPair } from 'jose';
import { issueToken, makeVerifier } from './session.mjs';

const target = 'demo-session-flow';
const environment = 'local';
const phase = process.argv[2];
if (!['before', 'after'].includes(phase) || process.env.POST_AI_TARGET !== target
    || process.env.POST_AI_ENVIRONMENT !== environment) {
  throw new Error('Run the sample check through Post-AI against the local demo session flow');
}

const legacy = await createSigningKey('RS256', 'legacy-rsa');
const current = phase === 'after' ? await createSigningKey('ML-DSA-65', 'current-ml-dsa') : legacy;
const available = phase === 'after' ? [current, legacy] : [legacy];
const verify = makeVerifier(available.map((key) => key.publicJwk), available.map((key) => key.algorithm));
const subject = 'synthetic-user';
const token = await issueToken({ subject, ...current });
const authorization = `Bearer ${token}`;
const [header, payload, signature] = token.split('.');
const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
const alteredPayload = Buffer.from(JSON.stringify({ ...claims, sub: 'modified-fixture' })).toString('base64url');

const validAccepted = await verify(authorization) === subject;
let invalidRejected = false;
try {
  await verify(`Bearer ${header}.${alteredPayload}.${signature}`);
} catch (error) {
  if (error?.code !== 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED') throw error;
  invalidRejected = true;
}
const legacyToken = await issueToken({ subject, ...legacy });
const legacyAccepted = await verify(`Bearer ${legacyToken}`) === subject;

console.log(JSON.stringify({
  asset: process.env.POST_AI_ASSET, release: process.env.POST_AI_RELEASE,
  target, environment, algorithm: current.algorithm, valid_accepted: validAccepted,
  invalid_rejected: invalidRejected, legacy_accepted: legacyAccepted,
  transport_bytes: Buffer.byteLength(`Authorization: ${authorization}\r\n`),
}));
if (!validAccepted || !invalidRejected || !legacyAccepted) process.exitCode = 1;

async function createSigningKey(algorithm, keyId) {
  const { privateKey, publicKey } = await generateKeyPair(algorithm, { extractable: true });
  return { algorithm, keyId, privateKey, publicJwk: { ...await exportJWK(publicKey), alg: algorithm, kid: keyId } };
}
