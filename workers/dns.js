/* eslint global-require: 0 */

'use strict';

const cluster = require('cluster');
const logger = require('../lib/logger').child({ component: 'dns-worker' });
const config = require('wild-config');
const { installCrashHandlers } = require('../lib/close-process');
const { runsWithoutCluster } = require('../lib/cluster-mode');

const workerName = 'dns';

const { closeProcess, isClosing } = installCrashHandlers(logger);

require('../lib/sentry').initSentry(workerName);

const run = () => {
    require('../lib/dns-server.js')()
        .then(() => {
            if (config.process.group) {
                process.setgid(config.process.group);
                logger.warn({ msg: 'Changed GID', group: config.process.group });
            }

            if (config.process.user) {
                process.setuid(config.process.user);
                logger.warn({ msg: 'Changed UID', user: config.process.user });
            }
        })
        .catch(err => {
            logger.error(err);
            closeProcess(3);
        });
};

if (cluster.isMaster) {
    logger.warn({ msg: 'Master process running', workerName });

    if (runsWithoutCluster(config[workerName].workers, config.process)) {
        run();
    } else {
        const fork = () => {
            if (isClosing()) {
                return;
            }
            let worker = cluster.fork();
            worker.on('online', () => {
                logger.warn({ msg: 'Worker came online', workerName, worker: worker.process.pid });
            });
        };

        for (let i = 0; i < config[workerName].workers; i++) {
            fork();
        }

        cluster.on('exit', (worker, code, signal) => {
            if (isClosing()) {
                return;
            }
            logger.warn({ msg: 'Worker died', workerName, worker: worker.process.pid, code, signal });
            setTimeout(() => fork(), 2000).unref();
        });
    }
} else {
    process.title = `pending-dns:${workerName}`;
    run();
}
