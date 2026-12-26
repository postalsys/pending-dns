'use strict';

/**
 * Whether the DNS server runs in the worker thread itself instead of in cluster processes.
 *
 * One worker needs no cluster, unless it has to change its user, which only a process of its own can do. On Windows
 * there is no choice: Node.js can not share a UDP socket between cluster processes there (write ENOTSUP), and there is
 * no user to change to.
 *
 * @param {Number} workers - Configured number of workers
 * @param {Object} processConfig - The [process] section of the configuration
 * @param {String} [platform]
 * @returns {Boolean}
 */
function runsWithoutCluster(workers, processConfig, platform = process.platform) {
    if (platform === 'win32') {
        return true;
    }
    return workers === 1 && !processConfig.user && !processConfig.group;
}

module.exports = { runsWithoutCluster };
