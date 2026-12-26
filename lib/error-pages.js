'use strict';

const fs = require('fs');
const pathlib = require('path');

const PACKAGE_ROOT = pathlib.join(__dirname, '..');

/**
 * Reads the template of an error page.
 *
 * A relative path is looked up from the working directory first, and then among the files that come with the package.
 * The defaults in config/default.toml are such paths, and the server is started from any folder when it is installed
 * from npm or runs as an executable.
 *
 * @param {String} path - Path from the [public.errors] section of the configuration
 * @returns {String}
 */
function readErrorPage(path) {
    try {
        return fs.readFileSync(path, 'utf-8');
    } catch (err) {
        if (err.code !== 'ENOENT' || pathlib.isAbsolute(path)) {
            throw err;
        }
        return fs.readFileSync(pathlib.join(PACKAGE_ROOT, path), 'utf-8');
    }
}

module.exports = { readErrorPage };
