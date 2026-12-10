import { readdirSync, readFileSync } from 'node:fs';

const [mode, ref, sha] = process.argv.slice(2);
const stableVersion = '(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)';

try {
  if (mode === 'check-release') {
    // The only writable release tag is a missing tag. Reruns are idempotent
    // if the tag already refers to this exact manifest.
    if (sha && sha !== process.argv[5]) {
      throw new Error(`Refusing to replace existing release tag ${ref}.`);
    }
    process.exit(0);
  }
  if (!/^[0-9a-f]{40}$/.test(sha ?? '')) throw new Error('Expected the full checked-out Git SHA.');
  const shaTag = `sha-${sha}`;
  if (mode === 'main' && ref === 'refs/heads/main') {
    console.log(`sha_tag=${shaTag}\naliases=edge latest`);
  } else if (mode === 'release') {
    const tag = new RegExp(`^refs/tags/v(${stableVersion})$`).exec(ref ?? '');
    if (!tag) throw new Error('Expected an official stable release tag vMAJOR.MINOR.PATCH.');
    const version = tag[1];
    const workspaces = readdirSync('packages', { withFileTypes: true }).filter(entry => entry.isDirectory());
    if (!workspaces.length) throw new Error('No workspaces found.');
    for (const workspace of workspaces) {
      const manifest = JSON.parse(readFileSync(`packages/${workspace.name}/package.json`, 'utf8'));
      if (manifest.version !== version) {
        throw new Error(`${manifest.name} version ${manifest.version} does not match v${version}.`);
      }
    }
    console.log(`sha_tag=${shaTag}\nrelease_tag=${version}\naliases=${version}`);
  } else {
    throw new Error('Image publication is supported only for main pushes and stable releases.');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
