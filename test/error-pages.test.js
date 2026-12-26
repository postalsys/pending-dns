'use strict';

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { readErrorPage } = require('../lib/error-pages');
const packageData = require('../package.json');

const DEFAULT = './views/errors/404.hbs';
const shipped = fs.readFileSync(path.join(__dirname, '..', 'views', 'errors', '404.hbs'), 'utf-8');

// runs a function with an empty folder as the working directory
function elsewhere(t, run) {
    const cwd = process.cwd();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pending-dns-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    process.chdir(dir);
    try {
        run(dir);
    } finally {
        process.chdir(cwd);
    }
}

test('a default page is found when the server is started from another folder', t => {
    elsewhere(t, () => assert.equal(readErrorPage(DEFAULT), shipped));
});

test('a page in the working directory wins over the one of the package', t => {
    elsewhere(t, dir => {
        fs.mkdirSync(path.join(dir, 'views', 'errors'), { recursive: true });
        fs.writeFileSync(path.join(dir, 'views', 'errors', '404.hbs'), 'my own');
        assert.equal(readErrorPage(DEFAULT), 'my own');
    });
});

test('a page that is nowhere is an error', t => {
    elsewhere(t, dir => {
        assert.throws(() => readErrorPage('./views/errors/none.hbs'), { code: 'ENOENT' });
        assert.throws(() => readErrorPage(path.join(dir, 'none.hbs')), { code: 'ENOENT' });
    });
});

test('the executables carry the pages', () => {
    assert.ok(packageData.pkg.assets.includes('views/**/*'));
});
