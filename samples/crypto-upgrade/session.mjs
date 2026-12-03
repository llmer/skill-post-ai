import { createLocalJWKSet, jwtVerify, SignJWT } from 'jose';

const issuer = 'urn:post-ai:sample-issuer';
const audience = 'urn:post-ai:sample-api';

export function issueToken({ subject, algorithm, keyId, privateKey }) {
  return new SignJWT({ sub: subject })
    .setProtectedHeader({ alg: algorithm, kid: keyId })
    .setIssuer(issuer)
    .setAudience(audience)
    .setExpirationTime('5m')
    .sign(privateKey);
}

export function makeVerifier(publicKeys, allowedAlgorithms) {
  const keys = createLocalJWKSet({ keys: publicKeys });
  return async (authorization) => {
    if (!authorization.startsWith('Bearer ')) throw new Error('Expected bearer authorization');
    const result = await jwtVerify(authorization.slice('Bearer '.length), keys, {
      algorithms: allowedAlgorithms, issuer, audience,
    });
    return result.payload.sub;
  };
}
