import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, existsSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { assetName, parseSums, ensureBinary, verifySums, RELEASE_SIGNING_KEYS } from '../bin/seedvault-mcp.mjs';

// A throwaway release key for the fake servers below.
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const testKeyHex = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
const signed = (sums) => ({ 'SHA256SUMS.txt': sums, 'SHA256SUMS.txt.sig': sign(null, Buffer.from(sums), privateKey) });

const launcher = fileURLToPath(new URL('../bin/seedvault-mcp.mjs', import.meta.url));

test('assetName maps node platforms to release assets', () => {
	assert.equal(assetName('linux', 'x64'), 'seedvault-linux-amd64');
	assert.equal(assetName('linux', 'arm64'), 'seedvault-linux-arm64');
	assert.equal(assetName('darwin', 'arm64'), 'seedvault-darwin-arm64');
	assert.equal(assetName('win32', 'x64'), 'seedvault-windows-amd64.exe');
	assert.throws(() => assetName('win32', 'arm64'), /no prebuilt/);
	assert.throws(() => assetName('freebsd', 'x64'), /SEEDVAULT_BIN/);
});

test('parseSums reads sha256sum output, including binary-mode markers', () => {
	const a = 'a'.repeat(64);
	const b = 'B'.repeat(64);
	const sums = parseSums(`${a}  seedvault-linux-amd64\n${b} *seedvault-windows-amd64.exe\ngarbage\n`);
	assert.equal(sums.get('seedvault-linux-amd64'), a);
	assert.equal(sums.get('seedvault-windows-amd64.exe'), 'b'.repeat(64));
	assert.equal(sums.size, 2);
});

function serve(files) {
	return new Promise((resolve) => {
		const server = createServer((req, res) => {
			const body = files[req.url.slice(1)];
			if (body === undefined) {
				res.writeHead(404).end();
				return;
			}
			res.writeHead(200).end(body);
		});
		server.listen(0, '127.0.0.1', () => resolve({ server, base: `http://127.0.0.1:${server.address().port}` }));
	});
}

test('ensureBinary downloads, verifies and caches the binary', async (t) => {
	const bin = Buffer.from('#!/bin/sh\necho fake\n');
	const sum = createHash('sha256').update(bin).digest('hex');
	const { server, base } = await serve({ ...signed(`${sum}  seedvault-linux-amd64\n`), 'seedvault-linux-amd64': bin });
	t.after(() => server.close());
	const dir = mkdtempSync(join(tmpdir(), 'svmcp-'));
	const path = await ensureBinary({ base, dir, asset: 'seedvault-linux-amd64', keys: [testKeyHex] });
	assert.deepEqual(readFileSync(path), bin);
	if (process.platform !== 'win32') assert.ok(statSync(path).mode & 0o100, 'executable');
	server.close();
	// Cached: a second call must not need the server.
	assert.equal(await ensureBinary({ base, dir, asset: 'seedvault-linux-amd64', keys: [testKeyHex] }), path);
});

test('ensureBinary refuses a binary whose SHA-256 does not match', async (t) => {
	const { server, base } = await serve({ ...signed(`${'0'.repeat(64)}  seedvault-linux-amd64\n`), 'seedvault-linux-amd64': 'tampered' });
	t.after(() => server.close());
	const dir = mkdtempSync(join(tmpdir(), 'svmcp-'));
	await assert.rejects(ensureBinary({ base, dir, asset: 'seedvault-linux-amd64', keys: [testKeyHex] }), /SHA-256 mismatch/);
	assert.equal(existsSync(join(dir, 'seedvault-linux-amd64')), false);
});

test('ensureBinary refuses an asset missing from SHA256SUMS.txt', async (t) => {
	const { server, base } = await serve(signed(''));
	t.after(() => server.close());
	await assert.rejects(ensureBinary({ base, dir: mkdtempSync(join(tmpdir(), 'svmcp-')), asset: 'seedvault-linux-amd64', keys: [testKeyHex] }), /not listed/);
});

// End to end against a real binary when SEEDVAULT_TEST_BIN is set (CI builds it).
test('launcher speaks MCP through a real seedvault binary', { skip: !process.env.SEEDVAULT_TEST_BIN }, async () => {
	const child = spawn(process.execPath, [launcher], { env: { ...process.env, SEEDVAULT_BIN: process.env.SEEDVAULT_TEST_BIN }, stdio: ['pipe', 'pipe', 'inherit'] });
	const lines = [];
	let buf = '';
	const next = () => new Promise((resolve) => {
		const check = () => {
			const nl = buf.indexOf('\n');
			if (nl === -1) return false;
			lines.push(JSON.parse(buf.slice(0, nl)));
			buf = buf.slice(nl + 1);
			resolve(lines.at(-1));
			return true;
		};
		if (!check()) child.stdout.on('data', function on(d) { buf += d; if (check()) child.stdout.off('data', on); });
	});
	child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '0' } } })}\n`);
	const init = await next();
	assert.equal(init.result.serverInfo.name, 'seedvault');
	assert.equal(init.result.protocolVersion, '2025-11-25');
	child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
	const list = await next();
	assert.ok(list.result.tools.some((t) => t.name === 'seedvault_resolve'));
	child.stdin.end();
	const code = await new Promise((r) => child.on('exit', r));
	assert.equal(code, 0);
});

// Regression: a root `bin/` rule in .gitignore once swallowed npm/bin/, so the
// published package would have had no entry point.
test('every package.json bin entry exists and is not git-ignored', () => {
	const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
	for (const rel of Object.values(pkg.bin)) {
		const abs = fileURLToPath(new URL(`../${rel}`, import.meta.url));
		assert.ok(existsSync(abs), `${rel} is missing`);
		const res = spawnSync('git', ['check-ignore', '-q', abs], { cwd: fileURLToPath(new URL('..', import.meta.url)) });
		if (res.error) return; // no git (e.g. installed from a tarball): nothing to check
		assert.notEqual(res.status, 0, `${rel} is git-ignored`);
	}
});

// Regression: the launcher trusted SHA256SUMS.txt from the same release as the binary, so whoever
// could upload release assets could swap both. The sums must carry a pinned-key signature.
test('ensureBinary refuses unsigned or wrongly signed SHA256SUMS.txt', async (t) => {
	const bin = Buffer.from('evil');
	const sum = createHash('sha256').update(bin).digest('hex');
	const sums = `${sum}  seedvault-linux-amd64\n`;
	const { server, base } = await serve({ 'SHA256SUMS.txt': sums, 'seedvault-linux-amd64': bin });
	t.after(() => server.close());
	await assert.rejects(ensureBinary({ base, dir: mkdtempSync(join(tmpdir(), 'svmcp-')), asset: 'seedvault-linux-amd64', keys: [testKeyHex] }), /HTTP 404/);
	const { server: s2, base: b2 } = await serve({ ...signed(sums), 'seedvault-linux-amd64': bin });
	t.after(() => s2.close());
	const dir = mkdtempSync(join(tmpdir(), 'svmcp-'));
	await assert.rejects(ensureBinary({ base: b2, dir, asset: 'seedvault-linux-amd64' }), /not signed by a pinned/);
	assert.equal(existsSync(join(dir, 'seedvault-linux-amd64')), false);
});

test('verifySums accepts only 64-byte signatures from listed keys', () => {
	const data = Buffer.from('x');
	const sig = sign(null, data, privateKey);
	assert.equal(verifySums(data, sig, [testKeyHex]), true);
	assert.equal(verifySums(Buffer.from('y'), sig, [testKeyHex]), false);
	assert.equal(verifySums(data, sig.subarray(1), [testKeyHex]), false);
	assert.equal(verifySums(data, sig, RELEASE_SIGNING_KEYS), false);
	assert.equal(RELEASE_SIGNING_KEYS.every((k) => /^[0-9a-f]{64}$/.test(k)), true);
});
