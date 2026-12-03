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
	/** Marks a bulk arm: the one TLS 1.3 suite its client offers. */
	ciphers?: string;
}

const HANDSHAKE_ARMS: Arm[] = [
	{ name: 'full, client default groups' },
	{ name: 'full, X25519 only', ecdhCurve: 'X25519' },
	{ name: 'full, P-256 only', ecdhCurve: 'P-256' },
	{ name: 'resumed, client default groups', resume: true },
];

const BULK_ARMS: Arm[] = ['TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256', 'TLS_CHACHA20_POLY1305_SHA256'].map(
	(suite) => ({ name: `bulk echo, ${suite}`, ciphers: suite })
);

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
	ciphers: arm.ciphers,
	session,
});

function handshake(port: number, arm: Arm, session?: Buffer): Promise<tls.TLSSocket> {
	return new Promise((resolve, reject) => {
		const socket = tls.connect(connectOptions(port, arm, session), () => resolve(socket));
		socket.on('error', reject);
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
		socket.once('error', reject);
		socket.once('close', () => reject(new Error('the connection closed before a session ticket arrived')));
	});
}

/** Resolves with the negotiated suite once all `bytes` have come back. */
function echo(port: number, arm: Arm, bytes: number): Promise<string> {
	return new Promise((resolve, reject) => {
		let received = 0;
		const socket = tls.connect(connectOptions(port, arm), () => {
			let sent = 0;
			const pump = () => {
				while (sent < bytes) {
					sent += CHUNK.length;
					if (!socket.write(CHUNK)) return void socket.once('drain', pump);
				}
			};
			pump();
		});
		socket.on('data', (data: Buffer) => {
			received += data.length;
			if (received >= bytes) {
				resolve(socket.getCipher().standardName);
				socket.destroy();
			}
		});
		socket.on('error', reject);
		socket.on('close', () => reject(new Error(`the connection closed after ${received} of ${bytes} bytes`)));
	});
}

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
	const echoLane = async () => {
		const suite = await echo(port, arm, bulkBytes);
		report.completed++;
		report.bytes += bulkBytes;
		report.label ||= `suite=${suite}`;
	};
	const go = new Promise<void>((resolve) => process.once('message', () => resolve()));
	process.send!('ready');
	await go;
	await Promise.all(Array.from({ length: concurrency }, arm.ciphers ? echoLane : handshakeLane));
	process.send!(report);
}

/** The proxy process: answers 'cpu' with its process CPU time, which includes every native thread. */
async function runProxy(): Promise<void> {
	const { cert, key, upstreamPath, workers } = JSON.parse(process.argv[3]);
	const port = await getFreePort();
	const proxy = new SymphonyProxy({
		workerThreads: workers,
		listeners: [{ host: '127.0.0.1', port }],
		routes: [
			{
				sni: 'localhost',
				upstreams: [{ kind: 'uds', path: upstreamPath }],
				terminateTls: true,
				cert: { certChain: cert, privateKey: key },
			},
		],
	});
	await proxy.start();
	process.on('message', (message) => {
		if (message === 'cpu') process.send!(process.cpuUsage());
		else void proxy.stop().then(() => process.exit(0));
	});
	process.send!({ port });
}

/** A child that exits before answering fails the run instead of leaving it waiting forever. */
const nextMessage = <T>(child: ChildProcess): Promise<T> =>
	new Promise((resolve, reject) => {
		if (!child.connected) return reject(new Error(`child ${child.pid} exited before answering`));
		const gone = () => {
			child.off('message', answered);
			reject(new Error(`child ${child.pid} exited before answering`));
		};
		const answered = (message: T) => {
			child.off('disconnect', gone);
			resolve(message);
		};
		child.once('disconnect', gone);
		child.once('message', answered);
	});

const exited = (child: ChildProcess): Promise<void> =>
	new Promise((resolve) => {
		if (child.exitCode !== null || child.signalCode !== null) resolve();
		else child.once('exit', () => resolve());
	});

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
	await new Promise<void>((resolve) => upstream.listen(upstreamPath, resolve));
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
			const { port } = await nextMessage<{ port: number }>(proxyProcess);
			const cpu = async () => {
				proxyProcess.send('cpu');
				const { user, system } = await nextMessage<NodeJS.CpuUsage>(proxyProcess);
				return user + system;
			};
			const run = async (arm: Arm, count = perClient) => {
				const children = Array.from({ length: clients }, () =>
					start(['--client', JSON.stringify({ port, arm, count, concurrency, bulkBytes })])
				);
				await Promise.all(children.map((child) => nextMessage(child)));
				const cpuBefore = await cpu();
				const started = process.hrtime.bigint();
				const results = children.map((child) => nextMessage<Report>(child));
				for (const child of children) child.send('go');
				const reports = await Promise.all(results);
				const seconds = Number(process.hrtime.bigint() - started) / 1e9;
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
				const prefix = `${name.padEnd(12)} ${arm.name.padEnd(42)}`;
				if (arm.ciphers) {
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
			if (proxyProcess.connected) proxyProcess.send('stop');
			await exited(proxyProcess);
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
