import { execFileSync } from 'node:child_process'
import { appendFileSync, readFileSync } from 'node:fs'

const env = process.env
const repository = env.GITHUB_REPOSITORY
const releaseBranch = 'xray'
const versionPattern = '(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)'
const rcPattern = new RegExp(`^v${versionPattern}-rc(?:\\.(0|[1-9][0-9]*))?$`)
const stablePattern = new RegExp(`^v${versionPattern}$`)
const versionFiles = [
  'package.json',
  'src-tauri/tauri.conf.json',
  'src-tauri/Cargo.toml',
  'Cargo.lock',
]
const read = (path) => readFileSync(path, 'utf8')
const run = (command, args, options = {}) =>
  execFileSync(command, args, { encoding: 'utf8', ...options }).trim()
const git = (...args) => run('git', args)
const gitFile = (sha, path) =>
  execFileSync('git', ['show', `${sha}:${path}`], { encoding: 'utf8' })
const isRc = (tag) => tag.match(rcPattern)?.[0] === tag
const isRelease = (tag) => isRc(tag) || stablePattern.test(tag)
const endpoint = (path) => `repos/${repository}/${path}`

const get = (path) => JSON.parse(run('gh', ['api', endpoint(path)]))

function api(path, body) {
  const response = run(
    'gh',
    ['api', '--method', 'POST', endpoint(path), '--input', '-'],
    { input: JSON.stringify(body) },
  )
  return response ? JSON.parse(response) : null
}

function output(values) {
  appendFileSync(
    env.GITHUB_OUTPUT,
    Object.entries(values)
      .map(([key, value]) => `${key}=${value}\n`)
      .join(''),
  )
}

function versionPatternFor(path) {
  if (path.endsWith('.json')) return /("version"\s*:\s*")[^"]+/
  return path === 'Cargo.lock'
    ? /(\[\[package\]\]\r?\nname = "clash-verge"\r?\nversion = ")[^"]+/
    : /(^version\s*=\s*")[^"]+/m
}

function validateVersions(tag, sha) {
  for (const path of versionFiles) {
    const content = sha ? gitFile(sha, path) : read(path)
    const version = path.endsWith('.json')
      ? JSON.parse(content).version
      : content.match(versionPatternFor(path))?.[0].split('"').at(-1)
    if (`v${version}` !== tag)
      throw new Error(`${path} version does not match ${tag}.`)
  }
}

function fetchReleaseBranch() {
  git(
    'fetch',
    '--no-tags',
    'origin',
    `+refs/heads/${releaseBranch}:refs/remotes/origin/${releaseBranch}`,
  )
}

function releaseOutput(tag, sha) {
  output({
    release_tag: tag,
    source_sha: sha,
    channel: isRc(tag) ? 'rc' : 'stable',
  })
}

function validateTag() {
  const tag = env.GITHUB_REF_NAME
  if (!isRelease(tag)) throw new Error('Expected a stable or RC release tag.')
  fetchReleaseBranch()
  const sha = git('rev-parse', `${env.GITHUB_SHA}^{commit}`)
  git('fetch', '--no-tags', 'origin', `refs/tags/${tag}`)
  if (git('rev-parse', 'FETCH_HEAD^{commit}') !== sha)
    throw new Error('The tag moved after this run started.')
  git('merge-base', '--is-ancestor', sha, `origin/${releaseBranch}`)
  validateVersions(tag, sha)
  releaseOutput(tag, sha)
}

function prepareDraft() {
  const tag = env.RELEASE_TAG
  verifyTarget()
  const result = run('gh', [
    'api',
    '--paginate',
    endpoint('releases?per_page=100'),
    '--jq',
    `.[] | select(.tag_name == ${JSON.stringify(tag)}) | {id, draft}`,
  ])
  const release = result ? JSON.parse(result) : null
  if (release && !release.draft)
    throw new Error('This release is already public.')
  const draft =
    release ||
    api('releases', {
      tag_name: tag,
      target_commitish: env.SOURCE_SHA,
      name: `Clash Verge Xray ${tag}`,
      body: 'Draft release, will be updated later.',
      draft: true,
      prerelease: isRc(tag),
    })
  output({ id: draft.id })
}

function verifyTarget(tag = env.RELEASE_TAG, sha = env.SOURCE_SHA) {
  const ref = get(`git/ref/tags/${tag}`)
  const target =
    ref.object.type === 'tag'
      ? get(`git/tags/${ref.object.sha}`).object
      : ref.object
  if (target.type !== 'commit' || target.sha !== sha)
    throw new Error('The release tag no longer points to the validated source.')
}

const commands = {
  'validate-tag': validateTag,
  'prepare-draft': prepareDraft,
  'verify-target': verifyTarget,
}
const command = commands[process.argv[2]]
if (!command) throw new Error('Unknown release command.')
command()
