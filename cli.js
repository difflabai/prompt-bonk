#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { installSkill, uninstallSkill, listSkills, createSkillScanner } from './skills.js';

// ---------------------------------------------------------------------------
// CLI — scan text from stdin, file, or argument
//        + openclaw skill management
// ---------------------------------------------------------------------------

const args = process.argv.slice(2);

// A skill command must be explicit. Use -- to scan literal positional text.
if (args[0] === 'skill' && args.length > 1 && !args.includes('--help') && !args.includes('-h')) {
  try {
    const { values, positionals } = parseArgs({
      args: args.slice(1),
      allowPositionals: true,
      options: {
        'skills-dir': { type: 'string' },
        json: { type: 'boolean', short: 'j' },
      },
    });
    const [command, target] = positionals;
    const skillsDir = values['skills-dir'];
    if (skillsDir === '') throw new Error('Expected a skills directory');
    if (['list', 'ls'].includes(command) && positionals.length === 1) {
      const skills = listSkills(skillsDir);
      if (values.json) console.log(JSON.stringify(skills, null, 2));
      else if (!skills.length) console.log('No skills installed.');
      else {
        for (const skill of skills) {
          console.log(`${skill.slug} (${skill.name}) — ${skill.description || '(no description)'}`);
          console.log(`  path: ${skill.path}  transform: ${skill.transform || 'none'}`);
        }
      }
    } else if (command === 'install' && positionals.length === 2) {
      const result = installSkill(target, { skillsDir });
      if (!result.ok) throw new Error(result.error);
      console.log(`Installed: ${result.path}`);
    } else if (['uninstall', 'remove'].includes(command) && positionals.length === 2) {
      const result = uninstallSkill(target, { skillsDir });
      if (!result.ok) throw new Error(result.error);
      console.log(`Uninstalled: ${target}`);
    } else {
      throw new Error('Use skill install <source>, skill uninstall <slug> or skill list');
    }
    process.exit(0);
  } catch (error) {
    console.error(`Error: ${error.message}`);
    process.exit(2);
  }
}

const flags = {};
const positional = [];

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--') {
    positional.push(...args.slice(i + 1));
    break;
  } else if (args[i] === '--threshold' || args[i] === '-t') {
    flags.threshold = parseFloat(args[++i]);
  } else if (args[i] === '--fast' || args[i] === '-f') {
    flags.fast = true;
  } else if (args[i] === '--json' || args[i] === '-j') {
    flags.json = true;
  } else if (args[i] === '--quiet' || args[i] === '-q') {
    flags.quiet = true;
  } else if (args[i] === '--file') {
    flags.file = args[++i];
  } else if (args[i] === '--skills') {
    flags.skills = true;
  } else if (args[i] === '--skills-dir') {
    flags.skillsDir = args[++i];
    if (!flags.skillsDir || flags.skillsDir.startsWith('-')) {
      console.error('Error: --skills-dir requires a directory');
      process.exit(2);
    }
  } else if (args[i] === '--no-skills') {
    flags.noSkills = true;
  } else if (args[i] === '--help' || args[i] === '-h') {
    console.log(`prompt-bonk — Scan text for prompt injection attempts

Usage:
  echo "text" | prompt-bonk [options]
  prompt-bonk --file input.txt [options]
  prompt-bonk "text to scan" [options]

Scan Options:
  --threshold, -t <n>  Score threshold (0-1, default: 0.50)
  --fast, -f           Stop at first high-confidence match
  --json, -j           Output full JSON result
  --quiet, -q          Exit code only (0=safe, 1=injection)
  --file <path>        Read text from file
  --skills             Enable built-in skill normalizers (off by default)
  --no-skills          Disable normalizers even if --skills is set
  --skills-dir <path>  Directory for scans and skill commands (default: ./skills)
  --help, -h           Show this help

Skill Management:
  prompt-bonk skill install <slug|url>   Import a ClawHub or Git manifest
  prompt-bonk skill uninstall <slug>     Remove a skill
  prompt-bonk skill list                 List installed skills

Exit codes:
  0  Text appears safe
  1  Prompt injection detected
  2  Error`);
    process.exit(0);
  } else if (!args[i].startsWith('-')) {
    positional.push(args[i]);
  }
}

// ---------------------------------------------------------------------------
// Scan mode
// ---------------------------------------------------------------------------

async function getText() {
  if (flags.file) {
    return readFileSync(flags.file, 'utf8');
  }
  if (positional.length > 0) {
    return positional.join(' ');
  }
  // Read from stdin
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => { data += chunk; });
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', reject);
    // Timeout after 5 seconds if no input
    setTimeout(() => {
      if (!data) {
        reject(new Error('No input received (timeout after 5s). Provide text via stdin, --file, or as argument.'));
      }
    }, 5000);
  });
}

try {
  const scan = createSkillScanner({
    enabled: flags.skills && !flags.noSkills,
    skillsDir: flags.skillsDir,
  });
  const text = await getText();
  const result = scan(text, {
    threshold: flags.threshold,
    fast: flags.fast,
  });

  if (flags.quiet) {
    process.exit(result.safe ? 0 : 1);
  }

  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    // Human-readable output
    const icon = result.safe ? 'SAFE' : 'BLOCKED';
    const scoreBar = '|' + '#'.repeat(Math.round(result.score * 20)) + '.'.repeat(20 - Math.round(result.score * 20)) + '|';

    console.log(`\n  ${icon}  score=${result.score}  verdict=${result.verdict}`);
    console.log(`  ${scoreBar}`);

    if (result.matches.length > 0) {
      console.log(`\n  Matches (${result.matches.length}):`);
      for (const m of result.matches.slice(0, 10)) {
        console.log(`    [${m.weight.toFixed(2)}] ${m.category}/${m.id}: ${m.description}`);
        console.log(`           "${m.matched.slice(0, 80)}"`);
      }
    }

    if (result.structural.signals.length > 0) {
      console.log(`\n  Structural signals:`);
      for (const s of result.structural.signals) {
        console.log(`    [${s.score.toFixed(2)}] ${s.id}: ${s.detail}`);
      }
    }

    // Show skill pipeline info if skills were active
    if (result.skills && result.skills.length > 0) {
      console.log(`\n  Skills pipeline:`);
      for (const s of result.skills) {
        const status = s.transformed ? 'transformed' : 'pass-through';
        console.log(`    ${s.skill} (${s.transform}): ${status}`);
      }
    }

    console.log();
  }

  process.exit(result.safe ? 0 : 1);
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(2);
}
