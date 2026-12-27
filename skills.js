// OpenClaw skills are data. Only the built-in transforms below can run.
import childProcess from 'node:child_process';
import {
  lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync,
  rmdirSync, rmSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { createPipeline, scan } from './scanner.js';

const DEFAULT_SKILLS_DIR = './skills';
const MAX_MANIFEST = 256 * 1024;
const MARKER = '.prompt-bonk';
const SLUG = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/;
const TRANSFORMS = new Map([
  ['nfkc', text => text.normalize('NFKC')],
  ['collapse-whitespace', text => text.replace(/\s+/gu, ' ')],
]);

function parseSource(source) {
  if (typeof source !== 'string') throw new Error('Missing skill source');
  if (SLUG.test(source)) return { slug: source, git: false };
  const scoped = source.match(/^@[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}\/(.+)$/);
  if (scoped && SLUG.test(scoped[1])) return { slug: scoped[1], git: false };

  const remote = source.match(/^(?:https:\/\/[a-zA-Z0-9][a-zA-Z0-9.-]*\/|git@[a-zA-Z0-9][a-zA-Z0-9.-]*:)(?:[a-zA-Z0-9][a-zA-Z0-9_.-]*\/)+([^/]+)$/);
  const slug = remote?.[1].replace(/\.git$/, '');
  if (slug && SLUG.test(slug)) return { slug, git: true };
  throw new Error('Expected a skill slug, @owner/slug or HTTPS or git@ repository URL');
}

function stat(path) {
  return lstatSync(path, { throwIfNoEntry: false });
}

function readManifest(dir) {
  if (!stat(dir)?.isDirectory()) throw new Error('Expected a skill directory');
  for (const name of ['SKILL.md', 'skill.md']) {
    const path = join(dir, name);
    const file = stat(path);
    if (!file) continue;
    if (!file.isFile() || file.size > MAX_MANIFEST) break;
    return readFileSync(path, 'utf8');
  }
  throw new Error('Expected a regular SKILL.md file up to 256 KiB');
}

function run(command, args) {
  try {
    return childProcess.execFileSync(command, args, {
      encoding: 'utf8', shell: false, stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 60000, maxBuffer: MAX_MANIFEST,
    });
  } catch (error) {
    // Avoid relaying remote output, URLs or credentials to the terminal.
    throw new Error(command + (error.code === 'ENOENT' ? ' is not installed' : ' failed'));
  }
}

function registryManifest(stage, source, slug) {
  run('clawhub', ['--workdir', stage, '--dir', 'skills', '--no-input', 'install', source]);
  const dir = join(stage, 'skills');
  if (!stat(dir)?.isDirectory()) throw new Error('Missing ClawHub skills directory');
  return readManifest(join(dir, slug));
}

function gitManifest(stage, source) {
  // A bare clone avoids checking out a working tree or running checkout filters.
  const repo = join(stage, 'repo');
  run('git', ['clone', '--bare', '--depth', '1', '--template=', '--', source, repo]);
  const tree = run('git', ['-C', repo, 'ls-tree', 'HEAD', '--', 'SKILL.md', 'skill.md']);
  const file = tree.match(/^100(?:644|755) blob ([0-9a-f]+)\t(?:SKILL|skill)\.md$/m);
  if (!file) throw new Error('Expected a regular SKILL.md at the repository root');
  return run('git', ['-C', repo, 'cat-file', 'blob', file[1]]);
}

/** Publish only the manifest after a successful download. Never overwrite an existing skill. */
export function installSkill(source, { skillsDir = DEFAULT_SKILLS_DIR } = {}) {
  try {
    const { slug, git } = parseSource(source);
    const dir = resolve(skillsDir);
    mkdirSync(dir, { recursive: true });
    if (!stat(dir)?.isDirectory()) throw new Error('Expected a skills directory');
    const dest = join(dir, slug);
    if (stat(dest)) throw new Error('A directory or file already exists for this skill');

    const stage = mkdtempSync(join(dir, '.install-'));
    try {
      const manifest = git ? gitManifest(stage, source) : registryManifest(stage, source, slug);
      if (!manifest.trim() || Buffer.byteLength(manifest) > MAX_MANIFEST) {
        throw new Error('Empty or oversized SKILL.md');
      }
      const ready = join(stage, 'ready');
      mkdirSync(ready);
      writeFileSync(join(ready, 'SKILL.md'), manifest, { flag: 'wx' });
      writeFileSync(join(ready, MARKER), '', { flag: 'wx' });
      renameSync(ready, dest);
      return { ok: true, path: dest };
    } finally {
      rmSync(stage, { recursive: true, force: true });
    }
  } catch (error) {
    return { ok: false, path: '', error: error.message };
  }
}

/** Only remove files managed by this installer. Leave manually added directories alone. */
export function uninstallSkill(slug, { skillsDir = DEFAULT_SKILLS_DIR } = {}) {
  try {
    if (typeof slug !== 'string' || !SLUG.test(slug)) throw new Error('Invalid skill slug');
    const dir = resolve(skillsDir);
    const dest = join(dir, slug);
    if (!stat(dir)?.isDirectory() || !stat(dest)?.isDirectory()) {
      throw new Error('Skill is not installed');
    }
    const manifest = join(dest, 'SKILL.md');
    const marker = join(dest, MARKER);
    if (!stat(marker)?.isFile() || !stat(manifest)?.isFile() || readdirSync(dest).length !== 2) {
      throw new Error('Refusing to remove an unmanaged skill or extra files');
    }
    unlinkSync(manifest);
    unlinkSync(marker);
    rmdirSync(dest);
    return { ok: true };
  } catch (error) {
    return { ok: false, error: error.message };
  }
}

// Read only simple, single-line frontmatter fields. Markdown (including any
// prescan-js blocks) is never compiled, evaluated, or exposed to the scanner.
function metadata(content) {
  const fields = Object.create(null);
  const header = content.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (header) {
    for (const line of header[1].split(/\r?\n/)) {
      const match = line.match(/^(name|description|prompt-bonk-prescan):\s*(.+)$/);
      if (match) fields[match[1]] = match[2].replace(/\p{Cc}/gu, '').trim();
    }
  }
  return fields;
}

export function loadSkills(skillsDir = DEFAULT_SKILLS_DIR) {
  const dir = resolve(skillsDir);
  if (!stat(dir)?.isDirectory()) return [];
  const skills = [];
  for (const slug of readdirSync(dir).sort()) {
    if (!SLUG.test(slug)) continue;
    const path = join(dir, slug);
    try {
      const fields = metadata(readManifest(path));
      const transform = fields['prompt-bonk-prescan'];
      skills.push({
        slug, path, name: fields.name || slug, description: fields.description || '',
        transform: TRANSFORMS.has(transform) ? transform : null,
      });
    } catch {
      // Skip unreadable, linked or oversized manifests.
    }
  }
  return skills;
}

export const listSkills = loadSkills;

export function buildPreScanPipeline(skills) {
  // Bound the work per scan to one pass per built-in, regardless of skill count.
  const steps = [];
  for (const [name, apply] of TRANSFORMS) {
    const skill = skills.find(s => s.transform === name);
    if (skill) steps.push({ slug: skill.slug, name, apply });
  }
  return function preScanPipeline(text) {
    const skillMeta = [];
    for (const { slug, name, apply } of steps) {
      const next = apply(text);
      skillMeta.push({ skill: slug, transform: name, transformed: next !== text });
      text = next;
    }
    return { text, skillMeta };
  };
}

/** The CLI and ATS agent both opt in explicitly. Setting a path alone has no effect. */
export function createSkillScanner({ enabled = false, skillsDir } = {}) {
  if (!enabled) return scan;
  const skills = loadSkills(skillsDir);
  if (!skills.some(s => s.transform)) return scan;
  return createPipeline(buildPreScanPipeline(skills)).scan;
}
