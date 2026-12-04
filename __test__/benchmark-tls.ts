/**
 * Benchmark: TLS cost on a TLS-terminating route — handshakes per key exchange group, and bulk
 * record encryption per cipher suite.
 *
 * The proxy runs in its own process with a fixed number of worker threads, so its CPU time is
 * measured apart from the clients', and enough client processes run to saturate it.
 *
 * The upstream is a Unix socket, so only the clients' connections use ephemeral ports. Each one
 * leaves a TIME_WAIT behind; on macOS (16384 ephemeral ports, 30 s TIME_WAIT) keep a run under
 * ~12000 connections (the default makes ~10000) and wait 30 s before the next.
 *
 * Run with a release build (debug numbers mean nothing):
 *   npm run build
 *   npm run benchmark:tls -- [--handshakes 1200] [--workers 2] [--clients 8] [--concurrency 6] [--mib 32]
 */

import { fork, type ChildProcess } from 'node:child_process';
import { rmSync } from 'node:fs';
import * as net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as tls from 'node:tls';
import { SymphonyProxy } from '../ts/proxy.js';
import { generateSelfSignedCert, getFreePort, issueCert } from './util.js';

interface Arm {
	name: string;
	ecdhCurve?: string;
	resume?: boolean;
	bulk?: { ciphers: string; maxVersion?: 'TLSv1.2' };
}

const HANDSHAKE_ARMS: Arm[] = [
	{ name: 'full, client default groups' },
	{ name: 'full, X25519 only', ecdhCurve: 'X25519' },
	{ name: 'full, P-256 only', ecdhCurve: 'P-256' },
	{ name: 'resumed, client default groups', resume: true },
];

const BULK_ARMS: Arm[] = [
	...['TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256', 'TLS_CHACHA20_POLY1305_SHA256'].map((ciphers) => ({
		name: `bulk echo, TLS 1.3 ${ciphers}`,
		bulk: { ciphers },
	})),
	...['ECDHE-RSA-AES256-GCM-SHA384', 'ECDHE-RSA-AES128-GCM-SHA256', 'ECDHE-RSA-CHACHA20-POLY1305'].map((ciphers) => ({
		name: `bulk echo, TLS 1.2 ${ciphers}`,
		bulk: { ciphers, maxVersion: 'TLSv1.2' as const },
	})),
];

const ANSWER_MS = 30_000;
// A measured arm takes a few seconds at the default sizes; this only bounds a lane that goes silent.
const RUN_MS = 600_000;

const CHUNK = Buffer.alloc(64 * 1024, 7);

function option(name: string, fallback: number): number {
	const at = process.argv.indexOf(`--${name}`);
	const value = at === -1 ? fallback : Number(process.argv[at + 1]);
	if (!Number.isInteger(value) || value < 1) throw new Error(`--${name} must be a positive integer`);
	return value;
}

const connectOptions = (port: number, arm: Arm, session?: Buffer): tls.ConnectionOptions => ({
	port,
	host: '127.0.0.1',
	servername: 'localhost',
	rejectUnauthorized: false,
	ecdhCurve: arm.ecdhCurve,
	ciphers: arm.bulk?.ciphers,
	maxVersion: arm.bulk?.maxVersion,
	session,
});

function handshake(port: number, arm: Arm, session?: Buffer): Promise<tls.TLSSocket> {
	return new Promise((resolve, reject) => {
		const socket = tls.connect(connectOptions(port, arm, session));
		const settle = (error?: Error) => {
			clearTimeout(timer);
			socket.off('secureConnect', connected).off('error', settle).off('close', closed);
			if (error) {
				socket.destroy();
				reject(error);
				return;
			}
			// A later error closes the socket, which is what the echo and readiness checks look for.
			socket.on('error', () => socket.destroy());
			resolve(socket);
		};
		const connected = () => settle();
		const closed = () => settle(new Error('the connection closed during its handshake'));
		const timer = setTimeout(() => settle(new Error('the handshake did not finish within 5 s')), 5000);
		socket.once('secureConnect', connected).once('error', settle).once('close', closed);
	});
}

function seedSession(port: number, arm: Arm): Promise<Buffer> {
	return new Promise((resolve, reject) => {
		const socket = tls.connect(connectOptions(port, arm));
		const timer = setTimeout(() => {
			socket.destroy();
			reject(new Error('no session ticket arrived within 5 s'));
		}, 5000);
		socket.once('session', (session: Buffer) => {
			clearTimeout(timer);
			resolve(session);
			socket.destroy();
		});
		socket.once('error', (error) => {
			clearTimeout(timer);
			socket.destroy();
			reject(error);
		});
		socket.once('close', () => {
			clearTimeout(timer);
			reject(new Error('the connection closed before a session ticket arrived'));
		});
	});
}

function echo(socket: tls.TLSSocket, bytes: number): Promise<void> {
	return new Promise((resolve, reject) => {
		if (socket.destroyed) return reject(new Error('the connection closed before its echo started'));
		let sent = 0;
		let received = 0;
		const settle = (error?: Error) => {
			socket.off('data', onData).off('error', settle).off('close', onClose).off('drain', pump);
			if (error) reject(error);
			else resolve();
		};
		const onData = (data: Buffer) => {
			received += data.length;
			if (received >= bytes) settle();
		};
		const onClose = () => settle(new Error(`the connection closed after ${received} of ${bytes} bytes`));
		const pump = () => {
			while (sent < bytes) {
				sent += CHUNK.length;
				if (!socket.write(CHUNK)) return void socket.once('drain', pump);
			}
		};
		socket.on('data', onData).on('error', settle).on('close', onClose);
		pump();
	});
}

/** A child whose parent is gone exits rather than keep running. */
const tell = (message: unknown, then: () => void = () => {}) =>
	process.send!(message, (error: Error | null) => (error ? process.exit(1) : then()));

interface Report {
	completed: number;
	resumed: number;
	bytes: number;
	label: string;
}

async function runClient(): Promise<void> {
	const { port, arm, count, concurrency, bulkBytes } = JSON.parse(process.argv[3]) as {
		port: number;
		arm: Arm;
		count: number;
		concurrency: number;
		bulkBytes: number;
	};
	process.once('disconnect', () => process.exit(1));
	const session = arm.resume ? await seedSession(port, arm) : undefined;
	const report: Report = { completed: 0, resumed: 0, bytes: 0, label: '' };
	let started = 0;
	const handshakeLane = async () => {
		while (started < count) {
			started++;
			const socket = await handshake(port, arm, session);
			report.completed++;
			if (socket.isSessionReused()) report.resumed++;
			const info = socket.getEphemeralKeyInfo() as { name?: string } | null;
			report.label ||= `group=${info?.name ?? 'hybrid (unnamed by this Node)'}`;
			socket.destroy();
		}
	};
	// Bulk connections open, and the server finishes their handshakes and upstream connects, before
	// the measured window, so it holds only record encryption.
	const bulkSockets = arm.bulk
		? await Promise.all(Array.from({ length: concurrency }, () => handshake(port, arm)))
		: [];
	await Promise.all(bulkSockets.map((socket) => echo(socket, CHUNK.length)));
	const echoLane = async (socket: tls.TLSSocket) => {
		await echo(socket, bulkBytes);
		socket.destroy();
		report.completed++;
		report.bytes += bulkBytes;
	};
	if (arm.bulk) {
		if (bulkSockets.some((socket) => socket.destroyed)) throw new Error('a bulk connection closed after its warm-up');
		report.label = `suite=${bulkSockets[0].getCipher().standardName}`;
	}
	const go = new Promise<void>((resolve) => process.once('message', () => resolve()));
	tell('ready');
	await go;
	if (arm.bulk) await Promise.all(bulkSockets.map(echoLane));
	else await Promise.all(Array.from({ length: concurrency }, handshakeLane));
	tell(report, () => process.exit(0));
}

/** Its `process.cpuUsage()` includes the proxy's native worker threads. */
async function runProxy(): Promise<void> {
	const { cert, key, upstreamPath, workers } = JSON.parse(process.argv[3]);
	let stopProxy = async () => {};
	process.once('disconnect', () => void stopProxy().finally(() => process.exit(1)));
	const port = await getFreePort();
	const proxy = new SymphonyProxy({
		workerThreads: workers,
		listeners: [{ host: '127.0.0.1', port }],
		routes: [
			{
				sni: 'localhost',
				upstreams: [{ kind: 'uds', path: upstreamPath }],
				sourceAddressHeader: 'none',
				terminateTls: true,
				cert: { certChain: cert, privateKey: key },
			},
		],
	});
	stopProxy = () => proxy.stop();
	await proxy.start();
	// The disconnect handler is already stopping the proxy, and exits once it has.
	if (!process.connected) return;
	process.on('message', (message) => {
		if (message === 'cpu') tell(process.cpuUsage());
		else void proxy.stop().then(() => process.exit(0));
	});
	tell({ port });
}

const nextMessage = <T>(child: ChildProcess, timeoutMs?: number): Promise<T> =>
	new Promise((resolve, reject) => {
		if (!child.connected) return reject(new Error(`child ${child.pid} exited before answering`));
		const settle = (error: Error | undefined, message?: T) => {
			clearTimeout(timer);
			child.off('message', answered);
			child.off('disconnect', gone);
			if (error) reject(error);
			else resolve(message as T);
		};
		const answered = (message: T) => settle(undefined, message);
		const gone = () => settle(new Error(`child ${child.pid} exited before answering`));
		const timer =
			timeoutMs === undefined
				? undefined
				: setTimeout(() => settle(new Error(`child ${child.pid} did not answer within ${timeoutMs} ms`)), timeoutMs);
		child.once('message', answered);
		child.once('disconnect', gone);
	});

const send = (child: ChildProcess, message: string): Promise<void> =>
	new Promise((resolve, reject) => {
		if (!child.connected) return reject(new Error(`child ${child.pid} is gone`));
		child.send(message, (error) => (error ? reject(error) : resolve()));
	});

async function stop(child: ChildProcess): Promise<void> {
	const exit = new Promise<void>((resolve) => {
		if (child.exitCode !== null || child.signalCode !== null) resolve();
		else child.once('exit', () => resolve());
	});
	if (child.connected) child.send('stop', () => {});
	const timer = setTimeout(() => child.kill('SIGKILL'), 10_000);
	await exit;
	clearTimeout(timer);
	if (child.exitCode !== 0)
		throw new Error(`proxy child ${child.pid} exited with ${child.exitCode ?? child.signalCode}`);
}

async function main(): Promise<void> {
	const handshakes = option('handshakes', 1200);
	const workers = option('workers', 2);
	// macOS caps a listen backlog at 128, which more connections in flight overrun.
	const clients = option('clients', 8);
	const concurrency = option('concurrency', 6);
	const bulkBytes = option('mib', 32) * 1024 * 1024;
	const perClient = Math.ceil(handshakes / clients);
	const upstreamPath = join(tmpdir(), `symphony-tls-bench-${process.pid}.sock`);
	const upstream = net.createServer((socket) => socket.on('error', () => {}).pipe(socket));
	await new Promise<void>((resolve, reject) => upstream.once('error', reject).listen(upstreamPath, resolve));
	const live = new Set<ChildProcess>();
	const start = (args: string[]) => {
		const child = fork(__filename, args);
		live.add(child);
		child.once('exit', () => live.delete(child));
		return child;
	};
	console.log(
		`node ${process.version} (OpenSSL ${process.versions.openssl}); proxy workerThreads=${workers}; ` +
			`${clients} client processes x ${concurrency} in flight; ${perClient * clients} handshakes per ` +
			`handshake arm; ${(clients * concurrency * bulkBytes) / 2 ** 20} MiB each way per bulk arm`
	);
	const certs = [
		{ name: 'RSA-2048', ...generateSelfSignedCert('localhost'), arms: [...HANDSHAKE_ARMS, ...BULK_ARMS] },
		{ name: 'ECDSA P-256', ...issueCert({ subject: 'localhost' }), arms: HANDSHAKE_ARMS },
	];
	try {
		for (const { name, cert, key, arms } of certs) {
			const proxyProcess = start(['--proxy', JSON.stringify({ cert, key, upstreamPath, workers })]);
			const { port } = await nextMessage<{ port: number }>(proxyProcess, ANSWER_MS);
			const cpu = async () => {
				const [{ user, system }] = await Promise.all([
					nextMessage<NodeJS.CpuUsage>(proxyProcess, ANSWER_MS),
					send(proxyProcess, 'cpu'),
				]);
				return user + system;
			};
			const run = async (arm: Arm, count = perClient) => {
				const children = Array.from({ length: clients }, () =>
					start(['--client', JSON.stringify({ port, arm, count, concurrency, bulkBytes })])
				);
				await Promise.all(children.map((child) => nextMessage(child, ANSWER_MS)));
				const cpuBefore = await cpu();
				const started = process.hrtime.bigint();
				const [reports] = await Promise.all([
					Promise.all(children.map((child) => nextMessage<Report>(child, RUN_MS))),
					Promise.all(children.map((child) => send(child, 'go'))),
				]);
				const seconds = Number(process.hrtime.bigint() - started) / 1e9;
				// A client counts a handshake at secureConnect, before the proxy has verified its Finished
				// and issued tickets; the idle wait lets that tail land inside the CPU sample.
				await new Promise((resolve) => setTimeout(resolve, 200));
				const sum = (field: 'completed' | 'resumed' | 'bytes') =>
					reports.reduce((total, report) => total + report[field], 0);
				return {
					seconds,
					cpuMicros: (await cpu()) - cpuBefore,
					completed: sum('completed'),
					resumed: sum('resumed'),
					mib: sum('bytes') / 2 ** 20,
					label: reports[0].label,
				};
			};

			await run(HANDSHAKE_ARMS[0], Math.ceil(perClient / 5));
			for (const arm of arms) {
				const { seconds, cpuMicros, completed, resumed, mib, label } = await run(arm);
				const prefix = `${name.padEnd(12)} ${arm.name.padEnd(52)}`;
				if (arm.bulk) {
					console.log(
						`${prefix} ${(mib / seconds).toFixed(0).padStart(6)} MiB/s each way ` +
							`${(cpuMicros / mib).toFixed(0).padStart(5)} µs proxy CPU/MiB  ${label}`
					);
				} else {
					console.log(
						`${prefix} ${String(Math.round(completed / seconds)).padStart(6)} handshakes/s ` +
							`${(cpuMicros / completed).toFixed(0).padStart(5)} µs proxy CPU/handshake  ${label}` +
							(arm.resume ? `  resumed=${((100 * resumed) / completed).toFixed(0)}%` : '')
					);
				}
			}
			await stop(proxyProcess);
		}
	} finally {
		for (const child of live) child.kill();
		upstream.close();
		rmSync(upstreamPath, { force: true });
	}
}

if (process.argv[2] === '--proxy') void runProxy();
else if (process.argv[2] === '--client') void runClient();
else void main();
