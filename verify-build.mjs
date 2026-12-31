// Check that the packages of a build come from a run of the app's own build
// workflow on its main branch or the version's tag:
//   node verify-build.mjs <folder> <owner/repo> <workflow file> <run id> <version>
// The folder holds SHA256SUMS and build.jwt, an identity token that GitHub
// signed for the run, with the digest of SHA256SUMS as its audience
// (scripts/hand-over-build.sh in the app's repository).
import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const ISSUER = 'https://token.actions.githubusercontent.com'
const MAX_AGE_DAYS = 14

export function check(jwt, sums, keys, { repo, workflow, runId, version }, now = Date.now()) {
  const [head, body, signature, ...rest] = jwt.trim().split('.')
  if (!signature || rest.length) throw new Error('build.jwt is not a token')
  const json = (part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'))
  const { alg, kid } = json(head)
  if (alg !== 'RS256') throw new Error(`unexpected algorithm ${alg}`)
  const jwk = keys.find((k) => k.kid === kid)
  if (!jwk) throw new Error('GitHub no longer has the key that signed this build: build again')
  if (!verify('RSA-SHA256', Buffer.from(`${head}.${body}`), createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(signature, 'base64url')))
    throw new Error("the token's signature is wrong")

  const claims = json(body)
  const refs = ['refs/heads/main', `refs/tags/v${version}`]
  const expected = {
    iss: ISSUER,
    aud: `oncemsg-build:${createHash('sha256').update(sums).digest('hex')}`,
    repository: repo,
    run_id: String(runId),
    ref: claims.ref,
    workflow_ref: `${repo}/.github/workflows/${workflow}@${claims.ref}`,
  }
  for (const [name, value] of Object.entries(expected))
    if (claims[name] !== value) throw new Error(`${name} is ${claims[name]}, not ${value}`)
  if (!refs.includes(claims.ref)) throw new Error(`the build was started on ${claims.ref}, not on main or v${version}`)
  const age = now / 1000 - claims.iat
  if (!(age > -300 && age < MAX_AGE_DAYS * 86400)) throw new Error(`the build is older than ${MAX_AGE_DAYS} days: build again`)
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [dir, repo, workflow, runId, version] = process.argv.slice(2)
  try {
    const { keys } = await (await fetch(`${ISSUER}/.well-known/jwks`)).json()
    check(readFileSync(`${dir}/build.jwt`, 'utf8'), readFileSync(`${dir}/SHA256SUMS`), keys, { repo, workflow, runId, version })
    console.log(`the packages come from run ${runId}`)
  } catch (e) {
    console.error(`::error::${e.message}`)
    process.exit(1)
  }
}
