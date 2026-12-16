import fs from 'node:fs/promises';
import path from 'node:path';
import * as esbuild from 'esbuild-wasm';
import postcss from 'postcss';
import tailwindcss from 'tailwindcss';
import autoprefixer from 'autoprefixer';

const outDir = path.resolve('..', 'src', 'main', 'resources', 'static');
const assetsDir = path.join(outDir, 'assets');

await fs.rm(outDir, { recursive: true, force: true });
await fs.mkdir(assetsDir, { recursive: true });

await esbuild.build({
  entryPoints: ['src/main.tsx'],
  bundle: true,
  minify: true,
  format: 'esm',
  jsx: 'automatic',
  target: ['es2022'],
  outfile: path.join(assetsDir, 'app.js'),
  alias: {
    '@': path.resolve('src'),
  },
  define: {
    'process.env.NODE_ENV': '"production"',
  },
});

const rawCss = await fs.readFile('src/index.css', 'utf8');
const cssResult = await postcss([tailwindcss('./tailwind.config.js'), autoprefixer()]).process(rawCss, {
  from: 'src/index.css',
  to: path.join(assetsDir, 'app.css'),
});
await fs.writeFile(path.join(assetsDir, 'app.css'), cssResult.css, 'utf8');

const html = `<!doctype html>
<html lang="en" class="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Boot Connect — Identity &amp; Authorization</title>
    <link rel="stylesheet" href="/assets/app.css" />
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/assets/app.js"></script>
  </body>
</html>
`;
await fs.writeFile(path.join(outDir, 'index.html'), html, 'utf8');
console.log('Built frontend assets into', outDir);
