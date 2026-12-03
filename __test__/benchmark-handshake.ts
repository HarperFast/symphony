/**
 * Benchmark: TLS handshake cost on a TLS-terminating route, per key exchange group.
 *
 * The proxy runs in its own process with a fixed number of worker threads, so its CPU time is
 * measured apart from the clients', and enough client processes run to saturate it: handshakes/s
 * is then the proxy's limit. Each arm reports handshakes/s and the proxy's CPU time per handshake.
 *
 * The upstream is a Unix socket, so only the clients' connections use ephemeral ports. Each one
 * leaves a TIME_WAIT behind; on macOS (16384 ephemeral ports, 30 s TIME_WAIT) keep a run under
 * ~12000 connections (the default makes ~10000) and wait 30 s before the next.
 *
 * Run with a release build (debug numbers mean nothing):
 *   npm run build
 *   npm run benchmark:handshake -- [--handshakes 1200] [--workers 2] [--clients 8] [--concurrency 6]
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
	resume: boolean;
}

const ARMS: Arm[] = [
	{ name: 'full, client default groups', resume: false },
	{ name: 'full, X25519 only', ecdhCurve: 'X25519', resume: false },
	{ name: 'full, P-256 only', ecdhCurve: 'P-256', resume: false },
	{ name: 'resumed, client default groups', resume: true },
];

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
		socket.once('session', (session: Buffer) => {
			resolve(session);
			socket.destroy();
		});
		socket.once('error', reject);
		socket.once('close', () => reject(new Error('the connection closed before a session ticket arrived')));
	});
}

async function runClient(): Promise<void> {
	const { port, arm, count, concurrency } = JSON.parse(process.argv[3]) as {
		port: number;
		arm: Arm;
		count: number;
		concurrency: number;
	};
	const session = arm.resume ? await seedSession(port, arm) : undefined;
	let started = 0;
	let completed = 0;
	let resumed = 0;
	let group = '';
	const lane = async () => {
		while (started < count) {
			started++;
			const socket = await handshake(port, arm, session);
			completed++;
			if (socket.isSessionReused()) resumed++;
			const info = socket.getEphemeralKeyInfo() as { name?: string } | null;
			group ||= info?.name ?? 'hybrid (unnamed by this Node)';
			socket.destroy();
		}
	};
	const go = new Promise<void>((resolve) => process.once('message', () => resolve()));
	process.send!('ready');
	await go;
	await Promise.all(Array.from({ length: concurrency }, lane));
	process.send!({ completed, resumed, group });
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

async function main(): Promise<void> {
	const handshakes = option('handshakes', 1200);
	const workers = option('workers', 2);
	// macOS caps a listen backlog at 128, which more connections in flight overrun.
	const clients = option('clients', 8);
	const concurrency = option('concurrency', 6);
	const perClient = Math.ceil(handshakes / clients);
	const total = perClient * clients;
	const upstreamPath = join(tmpdir(), `symphony-handshake-bench-${process.pid}.sock`);
	const upstream = net.createServer((socket) => socket.on('error', () => {}).pipe(socket));
	await new Promise<void>((resolve) => upstream.listen(upstreamPath, resolve));
	console.log(
		`node ${process.version} (OpenSSL ${process.versions.openssl}); proxy workerThreads=${workers}; ` +
			`${clients} client processes x ${concurrency} in flight; ${total} handshakes per arm`
	);
	const certs = [
		{ name: 'RSA-2048', ...generateSelfSignedCert('localhost') },
		{ name: 'ECDSA P-256', ...issueCert({ subject: 'localhost' }) },
	];
	for (const { name, cert, key } of certs) {
		const proxyProcess = fork(__filename, ['--proxy', JSON.stringify({ cert, key, upstreamPath, workers })]);
		const { port } = await nextMessage<{ port: number }>(proxyProcess);
		const cpu = async () => {
			proxyProcess.send('cpu');
			const { user, system } = await nextMessage<NodeJS.CpuUsage>(proxyProcess);
			return user + system;
		};
		const run = async (arm: Arm, count = perClient) => {
			const children = Array.from({ length: clients }, () =>
				fork(__filename, ['--client', JSON.stringify({ port, arm, count, concurrency })])
			);
			await Promise.all(children.map((child) => nextMessage(child)));
			const cpuBefore = await cpu();
			const started = process.hrtime.bigint();
			const results = children.map((child) =>
				nextMessage<{ completed: number; resumed: number; group: string }>(child)
			);
			for (const child of children) child.send('go');
			const reports = await Promise.all(results);
			const seconds = Number(process.hrtime.bigint() - started) / 1e9;
			return { seconds, cpuMicros: (await cpu()) - cpuBefore, reports };
		};

		await run(ARMS[0], Math.ceil(perClient / 5));
		for (const arm of ARMS) {
			const { seconds, cpuMicros, reports } = await run(arm);
			const completed = reports.reduce((sum, report) => sum + report.completed, 0);
			const resumed = reports.reduce((sum, report) => sum + report.resumed, 0);
			console.log(
				`${name.padEnd(12)} ${arm.name.padEnd(31)} ${String(Math.round(completed / seconds)).padStart(6)} handshakes/s ` +
					`${(cpuMicros / completed).toFixed(0).padStart(5)} µs proxy CPU/handshake  group=${reports[0].group}` +
					(arm.resume ? `  resumed=${((100 * resumed) / completed).toFixed(0)}%` : '')
			);
		}
		proxyProcess.send('stop');
		await new Promise((resolve) => proxyProcess.once('exit', resolve));
	}
	upstream.close();
	rmSync(upstreamPath, { force: true });
}

if (process.argv[2] === '--proxy') void runProxy();
else if (process.argv[2] === '--client') void runClient();
else void main();
