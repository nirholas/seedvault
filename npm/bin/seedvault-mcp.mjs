#!/usr/bin/env node
// npx launcher for `seedvault mcp`.
//
// Downloads the seedvault release binary that matches this package's version,
// checks it against the release's SHA256SUMS.txt, caches it and runs
// `seedvault mcp` with stdio passed straight through. A binary that fails the
// check is deleted and never run. SEEDVAULT_BIN skips the download entirely.
//
// stdout belongs to the MCP protocol: everything this launcher says goes to
// stderr.

import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = 'nirholas/seedvault';
const FETCH_TIMEOUT_MS = 120_000;

const PLATFORMS = { linux: 'linux', darwin: 'darwin', win32: 'windows' };
const ARCHES = { x64: 'amd64', arm64: 'arm64' };
// Release targets, as built by .github/workflows/release.yml.
const TARGETS = new Set(['linux-amd64', 'linux-arm64', 'darwin-amd64', 'darwin-arm64', 'windows-amd64']);

/** Release asset name for a Node platform/arch pair. */
export function assetName(platform, arch) {
	const os = PLATFORMS[platform];
	const cpu = ARCHES[arch];
	if (!os || !cpu) {
		throw new Error(`seedvault has no release for ${platform}/${arch}; build it from source and set SEEDVAULT_BIN to its path`);
	}
	const target = `${os}-${cpu}`;
	if (!TARGETS.has(target)) {
		throw new Error(`no prebuilt seedvault binary for ${target}; build it from source and set SEEDVAULT_BIN to its path`);
	}
	return `seedvault-${target}${os === 'windows' ? '.exe' : ''}`;
}

/** Parse `sha256sum` output (text or binary mode) into a Map of asset -> lowercase hex digest. */
export function parseSums(text) {
	const sums = new Map();
	for (const line of text.split(/\r?\n/)) {
		const m = /^([0-9a-fA-F]{64}) [ *](.+)$/.exec(line.trim());
		if (m) sums.set(m[2], m[1].toLowerCase());
	}
	return sums;
}

async function download(url) {
	const res = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
	if (!res.ok) throw new Error(`GET ${url} failed: HTTP ${res.status}`);
	return Buffer.from(await res.arrayBuffer());
}

/**
 * Return the path of a verified binary in `dir`, downloading it from `base` if
 * it is not cached yet. The download lands in a temporary file and is only
 * renamed into place after its SHA-256 matches SHA256SUMS.txt.
 */
export async function ensureBinary({ base, dir, asset }) {
	const target = join(dir, asset);
	if (existsSync(target)) return target;

	const sums = parseSums((await download(`${base}/SHA256SUMS.txt`)).toString('utf8'));
	const expected = sums.get(asset);
	if (!expected) throw new Error(`${asset} is not listed in ${base}/SHA256SUMS.txt`);

	const body = await download(`${base}/${asset}`);
	const actual = createHash('sha256').update(body).digest('hex');
	if (actual !== expected) {
		throw new Error(`SHA-256 mismatch for ${asset}: expected ${expected}, got ${actual}. Refusing to run it.`);
	}

	mkdirSync(dir, { recursive: true });
	const tmp = `${target}.${process.pid}.tmp`;
	try {
		writeFileSync(tmp, body, { mode: 0o755 });
		chmodSync(tmp, 0o755);
		renameSync(tmp, target);
	} catch (err) {
		rmSync(tmp, { force: true });
		throw err;
	}
	return target;
}

function packageVersion() {
	const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
	return pkg.version;
}

async function resolveBinary() {
	if (process.env.SEEDVAULT_BIN) return process.env.SEEDVAULT_BIN;
	const version = `v${packageVersion()}`;
	const base = `https://github.com/${REPO}/releases/download/${version}`;
	const cache = process.env.SEEDVAULT_MCP_CACHE || join(homedir(), '.cache', 'seedvault-mcp');
	const asset = assetName(process.platform, process.arch);
	const dir = join(cache, version);
	if (!existsSync(join(dir, asset))) process.stderr.write(`[seedvault-mcp] downloading ${asset} ${version} from GitHub Releases...\n`);
	return ensureBinary({ base, dir, asset });
}

async function main() {
	let bin;
	try {
		bin = await resolveBinary();
	} catch (err) {
		process.stderr.write(`[seedvault-mcp] ${err.message}\n`);
		process.exit(1);
	}
	const child = spawn(bin, ['mcp', ...process.argv.slice(2)], { stdio: 'inherit', windowsHide: true });
	for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
		process.on(sig, () => child.kill(sig));
	}
	child.on('error', (err) => {
		process.stderr.write(`[seedvault-mcp] could not start ${bin}: ${err.message}\n`);
		process.exit(1);
	});
	child.on('exit', (code, signal) => process.exit(signal ? 1 : (code ?? 1)));
}

function isMain() {
	if (!process.argv[1]) return false;
	try {
		return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
	} catch {
		return false;
	}
}

if (isMain()) main();
