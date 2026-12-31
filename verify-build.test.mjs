import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { test } from 'node:test'
import { check } from './verify-build.mjs'

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const keys = [{ ...publicKey.export({ format: 'jwk' }), kid: 'k' }]
const sums = Buffer.from('abc  OnceMsg_1.2.3_x64-setup.exe\n')
const want = { repo: 'o/app', workflow: 'windows.yml', runId: '7', version: '1.2.3' }
const good = {
  iss: 'https://token.actions.githubusercontent.com',
  aud: `oncemsg-build:${createHash('sha256').update(sums).digest('hex')}`,
  repository: 'o/app', run_id: '7', ref: 'refs/heads/main', iat: Math.floor(Date.now() / 1000),
  workflow_ref: 'o/app/.github/workflows/windows.yml@refs/heads/main',
}
const part = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
const token = (claims, key = privateKey) => {
  const text = `${part({ alg: 'RS256', kid: 'k' })}.${part({ ...good, ...claims })}`
  return `${text}.${sign('RSA-SHA256', Buffer.from(text), key).toString('base64url')}`
}
const bad = (name, claims, message, s = sums) => test(name, () => assert.throws(() => check(token(claims), s, keys, want), message))
const on = (ref) => ({ ref, workflow_ref: `o/app/.github/workflows/windows.yml@${ref}` })

test('a build on main', () => check(token({}), sums, keys, want))
test("a build on the version's tag", () => check(token(on('refs/tags/v1.2.3')), sums, keys, want))
bad('another branch', on('refs/heads/x'), /started on/)
bad("another version's tag", on('refs/tags/v1.2.2'), /started on/)
bad('another repository', { repository: 'o/fork' }, /repository/)
bad('another run', { run_id: '8' }, /run_id/)
bad('another workflow', { workflow_ref: 'o/app/.github/workflows/x.yml@refs/heads/main' }, /workflow_ref/)
bad('changed checksums', {}, /aud/, Buffer.from('def  x\n'))
bad('an old build', { iat: good.iat - 15 * 86400 }, /older/)
test('a forged signature', () => {
  const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
  assert.throws(() => check(token({}, other), sums, keys, want), /signature/)
})
