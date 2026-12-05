// An npm-style node_modules tree with symbolic links, as pnpm and `npm link` lay one out:
// the packages are in node_modules/.store/<name>@<version>/node_modules/<name>, and what a
// program requires is a link to there; a package finds its own dependencies through links
// beside it. `run node-links` prints `node-links: OK` or the checks that failed.
'use strict';
const fs = require('fs'), path = require('path'), assert = require('assert');
const work = path.resolve(process.argv[2] || 'links-work');
let failed = 0;
const check = (what, f) => {
  try { f(); console.log(`node-links: ok   ${what}`); } catch (e) { failed++; console.log(`node-links: FAIL ${what}: ${String(e.message).split('\n')[0]}`); }
};

fs.rmSync(work, { recursive: true, force: true });
const store = path.join(work, 'node_modules/.store');
const pkg = (name, version, deps, code) => {
  const home = path.join(store, `${name}@${version}`, 'node_modules');
  fs.mkdirSync(path.join(home, name, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(home, name, 'package.json'), JSON.stringify({ name, version, main: 'lib/index.js', bin: { [name]: 'lib/cli.js' } }));
  fs.writeFileSync(path.join(home, name, 'lib/index.js'), code);
  fs.writeFileSync(path.join(home, name, 'lib/cli.js'), `console.log('${name} cli');\n`);
  // Its dependencies: links beside it, to the packages' own folders.
  for (const [dep, v] of Object.entries(deps)) fs.symlinkSync(path.join('..', '..', `${dep}@${v}`, 'node_modules', dep), path.join(home, dep), 'dir');
  return path.join(home, name);
};
check('a tree of three packages, each linked to its dependencies', () => {
  pkg('leaf', '1.0.0', {}, `module.exports = { name: 'leaf', file: __filename };\n`);
  pkg('middle', '2.1.0', { leaf: '1.0.0' }, `const leaf = require('leaf');\nmodule.exports = { name: 'middle', leaf, file: __filename };\n`);
  pkg('top', '3.0.0', { middle: '2.1.0', leaf: '1.0.0' }, `module.exports = { name: 'top', middle: require('middle'), leaf: require('leaf'), file: __filename };\n`);
  // What the app requires: a link in its own node_modules, and a .bin link to a file.
  fs.symlinkSync(path.join('.store', 'top@3.0.0', 'node_modules', 'top'), path.join(work, 'node_modules/top'), 'dir');
  fs.mkdirSync(path.join(work, 'node_modules/.bin'));
  fs.symlinkSync('../top/lib/cli.js', path.join(work, 'node_modules/.bin/top'));
  fs.writeFileSync(path.join(work, 'app.js'), `module.exports = require('top');\n`);
});
let top;
check('require through the links: every package loads, each once', () => {
  top = require(path.join(work, 'app.js'));
  assert.strictEqual(top.name, 'top');
  assert.strictEqual(top.middle.leaf.name, 'leaf');
  assert.strictEqual(top.leaf, top.middle.leaf, 'leaf was loaded twice');
});
check('a module\'s file name is its real path, not the link\'s', () => {
  assert.strictEqual(top.file, path.join(store, 'top@3.0.0/node_modules/top/lib/index.js'));
  assert.strictEqual(top.leaf.file, path.join(store, 'leaf@1.0.0/node_modules/leaf/lib/index.js'));
});
check('lstat, stat, readlink and realpath of a link to a folder', () => {
  const link = path.join(work, 'node_modules/top');
  assert.ok(fs.lstatSync(link).isSymbolicLink() && fs.statSync(link).isDirectory());
  assert.strictEqual(fs.readlinkSync(link), path.join('.store', 'top@3.0.0', 'node_modules', 'top'));
  assert.strictEqual(fs.realpathSync(link), path.join(store, 'top@3.0.0/node_modules/top'));
  assert.strictEqual(fs.realpathSync.native(path.join(link, 'lib/index.js')), path.join(store, 'top@3.0.0/node_modules/top/lib/index.js'));
});
check('a link to a file through a link to a folder (.bin)', () => {
  const bin = path.join(work, 'node_modules/.bin/top');
  assert.strictEqual(fs.readFileSync(bin, 'utf8'), "console.log('top cli');\n");
  assert.strictEqual(fs.realpathSync(bin), path.join(store, 'top@3.0.0/node_modules/top/lib/cli.js'));
});
check('a listing with file types shows the links as links', () => {
  const kinds = Object.fromEntries(fs.readdirSync(path.join(work, 'node_modules'), { withFileTypes: true }).map(d => [d.name, d.isSymbolicLink() ? 'link' : d.isDirectory() ? 'dir' : 'file']));
  assert.deepStrictEqual(kinds, { '.bin': 'dir', '.store': 'dir', top: 'link' });
});
check('a link that points nowhere, and a loop', () => {
  fs.symlinkSync('missing', path.join(work, 'dangling'));
  assert.ok(fs.lstatSync(path.join(work, 'dangling')).isSymbolicLink() && !fs.existsSync(path.join(work, 'dangling')));
  fs.symlinkSync('b', path.join(work, 'a'));
  fs.symlinkSync('a', path.join(work, 'b'));
  assert.throws(() => fs.readFileSync(path.join(work, 'a')), { code: 'ELOOP' });
});
check('removing the tree removes the links, not what they point at twice', () => {
  fs.rmSync(work, { recursive: true });
  const left = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { left.push(path.relative(work, path.join(d, e.name))); if (e.isDirectory()) walk(path.join(d, e.name)); } };
  if (fs.existsSync(work)) walk(work);
  assert.ok(!fs.existsSync(work), `left behind: ${left.join(' ') || 'the folder itself'}`);
});
console.log(failed ? `node-links: ${failed} FAILED` : 'node-links: OK');
