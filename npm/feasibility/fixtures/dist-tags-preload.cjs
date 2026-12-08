'use strict';
// Offline publisher tests substitute only the response at the registry GET boundary.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

globalThis.fetch = async (url, options) => {
  const address = new URL(url);
  assert.equal(address.origin, 'https://registry.npmjs.org');
  const match = /^\/-\/package\/([^/]+)\/dist-tags$/.exec(address.pathname);
  assert.ok(match, 'request must target the unversioned dist-tags endpoint');
  assert.equal(options.redirect, 'error');
  assert.equal(options.method ?? 'GET', 'GET');
  assert.ok(options.signal);
  const packageName = decodeURIComponent(match[1]);
  const expectedNames = JSON.parse(process.env.FIXTURE_DIST_TAG_PACKAGES);
  assert.ok(expectedNames.includes(packageName));
  fs.appendFileSync(path.join(process.env.PUBLISH_FIXTURE, 'calls.jsonl'),
    JSON.stringify(['dist-tags', packageName]) + '\n');
  return new Response(process.env.FIXTURE_DIST_TAG_BODY);
};
