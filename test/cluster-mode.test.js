'use strict';

const test = require('node:test');
const assert = require('node:assert').strict;

const { runsWithoutCluster } = require('../lib/cluster-mode');

test('several workers run in a cluster, one does not', () => {
    assert.equal(runsWithoutCluster(2, {}, 'linux'), false);
    assert.equal(runsWithoutCluster(1, {}, 'linux'), true);
});

test('changing the user or group needs a process of its own', () => {
    assert.equal(runsWithoutCluster(1, { user: 'www-data' }, 'linux'), false);
    assert.equal(runsWithoutCluster(1, { group: 'www-data' }, 'darwin'), false);
});

test('Windows never uses a cluster, UDP sockets can not be shared there', () => {
    assert.equal(runsWithoutCluster(2, {}, 'win32'), true);
    assert.equal(runsWithoutCluster(2, { user: 'www-data' }, 'win32'), true);
});
