import { createRemoteJWKSet, jwtVerify } from 'jose';

interface Env {
  JWKS_URL: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const authorization = request.headers.get('Authorization');
    if (!authorization?.startsWith('Bearer ')) return new Response(null, { status: 401 });

    const keys = createRemoteJWKSet(new URL(env.JWKS_URL));
    try {
      await jwtVerify(authorization.slice(7), keys, {
        algorithms: ['RS256'],
        issuer: 'sample-vercel-jwt',
        audience: 'sample-files',
      });
      return new Response('Authorized');
    } catch {
      return new Response(null, { status: 401 });
    }
  },
};
