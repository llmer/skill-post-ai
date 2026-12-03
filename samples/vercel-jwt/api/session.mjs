import { importPKCS8, importSPKI, jwtVerify, SignJWT } from 'jose';

const alg = 'RS256';
const issuer = 'sample-vercel-jwt';
const audience = 'sample-dashboard';

export async function issueSession(subject, signingPem) {
  const signingKey = await importPKCS8(signingPem, alg);
  const token = await new SignJWT({ sub: subject })
    .setProtectedHeader({ alg, kid: 'sample-session-key' })
    .setIssuer(issuer)
    .setAudience(audience)
    .setExpirationTime('10m')
    .sign(signingKey);
  return new Response(null, {
    status: 204,
    headers: { 'Set-Cookie': `session=${token}; Secure; HttpOnly; SameSite=Lax; Path=/` },
  });
}

export async function verifySession(token, publicPem) {
  const publicKey = await importSPKI(publicPem, alg);
  return jwtVerify(token, publicKey, { algorithms: [alg], issuer, audience });
}
