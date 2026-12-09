'use strict';

import { popen } from 'fs';

const LAB_CTL = '/usr/bin/lab-ctl';
const IPV4 = /^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/;

function run(args) {
	let handle = popen(`${LAB_CTL} ${args} 2>&1`, 'r');
	if (!handle)
		return { ok: false, output: 'cannot start lab-ctl' };
	let output = handle.read('all');
	let code = handle.close();
	return { ok: code == 0, output };
}

function valid_target(ip) {
	return ip == null || ip == '' || match(ip, IPV4) != null;
}

function bounded(value, low, high, fallback) {
	if (value == null)
		return fallback;
	let number = +value;
	if (number != number || number < low || number > high)
		return null;
	return number;
}

function with_target(command, req) {
	let ip = req.args.ip;
	if (!valid_target(ip))
		return { ok: false, output: 'invalid ip' };
	return run(ip ? `${command} ${ip}` : command);
}

const methods = {
	status: {
		call: () => run('status')
	},
	passive: {
		args: { ip: '' },
		call: (req) => with_target('passive', req)
	},
	mitm: {
		args: { ip: '' },
		call: (req) => with_target('mitm', req)
	},
	trace_on: {
		args: { ip: '' },
		call: (req) => with_target('trace-on', req)
	},
	trace_off: {
		call: () => run('trace-off')
	},
	chaos: {
		args: { delay: 120, jitter: 25, loss: 3 },
		call: (req) => {
			let delay = bounded(req.args.delay, 0, 5000, 120);
			let jitter = bounded(req.args.jitter, 0, 2000, 25);
			let loss = bounded(req.args.loss, 0, 100, 3);
			if (delay == null || jitter == null || loss == null)
				return { ok: false, output: 'value out of range' };
			return run(`chaos ${int(delay)} ${int(jitter)} ${int(loss)}`);
		}
	},
	chaos_off: {
		call: () => run('chaos-off')
	},
	stop: {
		call: () => run('stop')
	}
};

return { paketoprovod: methods };
