import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const algorithm = 'ML-DSA-65';
const args = process.argv.slice(2);
if (args.length !== 0 && (args.length !== 2 || args[0] !== '--jose-project')) {
  console.error('Usage: node probe.mjs [--jose-project PATH]');
  process.exit(2);
}

const mode = args.length ? 'jose-roundtrip' : 'webcrypto-roundtrip';
const report = { evidence: 'local-runtime', node: process.version, algorithm, mode };
let step = 'generate-key';

try {
  const { publicKey, privateKey } = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  if (args.length) {
    step = 'load-jose';
    const requireFromProject = createRequire(resolve(args[1], 'package.json'));
    const packageUrl = pathToFileURL(requireFromProject.resolve('jose'));
    const { SignJWT, createLocalJWKSet, jwtVerify } = await import(packageUrl);
    step = 'export-public-jwk';
    const publicJwk = await crypto.subtle.exportKey('jwk', publicKey);
    const kid = 'local-pqc-review-probe';
    const jwks = createLocalJWKSet({ keys: [{ ...publicJwk, alg: algorithm, kid }] });
    const options = { algorithms: [algorithm], issuer: 'pqc-review', audience: 'local-fixture' };
    step = 'sign-jwt';
    const token = await new SignJWT({ sub: 'synthetic-fixture' })
      .setProtectedHeader({ alg: algorithm, kid })
      .setIssuer(options.issuer)
      .setAudience(options.audience)
      .setExpirationTime('5m')
      .sign(privateKey);
    step = 'verify-jwt';
    const result = await jwtVerify(token, jwks, options);
    const [header, payload, signature] = token.split('.');
    const changedPayload = Buffer.from(JSON.stringify({
      ...JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')),
      sub: 'modified-fixture',
    })).toString('base64url');
    step = 'reject-modified-jwt';
    let rejected = false;
    try {
      await jwtVerify(`${header}.${changedPayload}.${signature}`, jwks, options);
    } catch (error) {
      if (error?.code !== 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED') throw error;
      rejected = true;
    }
    Object.assign(report, { verified: result.payload.sub === 'synthetic-fixture', rejectedModified: rejected,
      jwtBytes: Buffer.byteLength(token), signatureChars: signature.length });
  } else {
    step = 'sign-and-verify';
    const data = new TextEncoder().encode('PQC review fixture');
    const changedData = new TextEncoder().encode('Modified review fixture');
    const signature = await crypto.subtle.sign(algorithm, privateKey, data);
    Object.assign(report, {
      verified: await crypto.subtle.verify(algorithm, publicKey, signature, data),
      rejectedModified: !await crypto.subtle.verify(algorithm, publicKey, signature, changedData),
      signatureBytes: signature.byteLength,
    });
  }
  report.result = report.verified && report.rejectedModified ? 'passed' : 'failed';
} catch (error) {
  const errorId = typeof error?.code === 'string' ? error.code : error?.name;
  Object.assign(report, { result: 'failed', step, error: errorId ?? 'Error' });
}

console.log(JSON.stringify(report, null, 2));
if (report.result === 'failed') process.exitCode = 1;
