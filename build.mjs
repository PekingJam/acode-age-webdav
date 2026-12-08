import esbuild from 'esbuild';
import { cpSync, mkdirSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

const outDir = 'dist';
rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

const result = await esbuild.build({
  entryPoints: ['src/main.js'],
  bundle: true,
  format: 'iife',
  target: ['chrome100'],
  outfile: `${outDir}/main.js`,
  minify: true,
  legalComments: 'none',
  charset: 'utf8',
});

console.log('bundle:', (readFileSync(`${outDir}/main.js`).length / 1024).toFixed(1), 'KB');
if (result.warnings.length) console.warn(result.warnings);

for (const f of ['plugin.json', 'readme.md', 'icon.png', 'LICENSE']) {
  try {
    cpSync(f, `${outDir}/${f}`);
  } catch (e) {
    if (f !== 'LICENSE') throw e;
  }
}

const zip = 'acode-age-webdav.zip';
rmSync(zip, { force: true });
execFileSync('python3', ['-c', `
import zipfile, os
with zipfile.ZipFile('${zip}', 'w', zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk('${outDir}'):
        for f in files:
            p = os.path.join(root, f)
            z.write(p, os.path.relpath(p, '${outDir}'))
`]);
console.log('zip:', zip, (readFileSync(zip).length / 1024).toFixed(1), 'KB');
