'use strict';

const esbuild = require('esbuild');
const fs = require('node:fs/promises');
const path = require('node:path');

const PROJECT_ROOT = __dirname;
const DIST_DIR = path.join(PROJECT_ROOT, 'dist');
const BUNDLE_DIR = path.join(DIST_DIR, 'bundle-min');
const ROOT_NODE_MODULES = path.join(PROJECT_ROOT, 'node_modules');
const RUNTIME_PACKAGES = ['serialport', 'ssh2'];
const REQUIRED_BUILD_OUTPUTS = ['cli.js', 'index.js'];
const SERIALPORT_PREBUILD_TARGETS = new Set([
  'darwin-x64+arm64',
  'linux-x64',
  'win32-ia32',
  'win32-x64',
]);

async function bundleMinified() {
  try {
    await ensureBuilt();

    process.stdout.write('Building minified bundle...\n');
    await fs.rm(BUNDLE_DIR, { recursive: true, force: true });
    await fs.mkdir(BUNDLE_DIR, { recursive: true });

    await bundleJavaScript();
    const copiedPackageCount = await copyRuntimeDependencies();
    await createEntryScripts();
    await createPackageJson();

    const stats = await getBundleStats(BUNDLE_DIR);
    process.stdout.write('Minified bundle created successfully.\n');
    process.stdout.write(`Output directory: ${path.relative(PROJECT_ROOT, BUNDLE_DIR)}\n`);
    process.stdout.write(`Total bundle size: ${formatBytes(stats.totalSize)}\n`);
    process.stdout.write(`Files included: ${stats.fileCount}\n`);
    process.stdout.write(`Runtime packages included: ${copiedPackageCount}\n`);
  } catch (error) {
    process.stderr.write(`Minified bundle creation failed: ${error.stack || error}\n`);
    process.exitCode = 1;
  }
}

async function ensureBuilt() {
  for (const output of REQUIRED_BUILD_OUTPUTS) {
    const inputPath = path.join(DIST_DIR, output);
    try {
      await fs.access(inputPath);
    } catch {
      throw new Error(`${path.relative(PROJECT_ROOT, inputPath)} not found. Run "npm run build" first.`);
    }
  }
}

async function bundleJavaScript() {
  process.stdout.write('Bundling JavaScript code...\n');

  await esbuild.build({
    stdin: {
      contents: `module.exports = {
  library: require('./index.js'),
  runCli: require('./cli.js').runCli,
};`,
      resolveDir: DIST_DIR,
      sourcefile: 'aily-connector-bundle-entry.js',
      loader: 'js',
    },
    bundle: true,
    platform: 'node',
    target: 'node20',
    format: 'cjs',
    outfile: path.join(BUNDLE_DIR, 'aily-connector.js'),
    external: RUNTIME_PACKAGES,
    minify: true,
    sourcemap: false,
    legalComments: 'none',
    logLevel: 'info',
  });
}

async function copyRuntimeDependencies() {
  process.stdout.write('Copying runtime dependencies and native modules...\n');

  const queue = RUNTIME_PACKAGES.map(name => ({ name, issuerDir: PROJECT_ROOT }));
  const copiedPackages = new Set();

  while (queue.length > 0) {
    const { name, issuerDir } = queue.shift();
    const packageDir = await findInstalledPackage(name, issuerDir);
    if (!packageDir) {
      throw new Error(`Runtime package "${name}" is not installed. Run "npm install" first.`);
    }

    const packageKey = path.normalize(packageDir).toLowerCase();
    if (copiedPackages.has(packageKey)) {
      continue;
    }

    const relativePackageDir = path.relative(ROOT_NODE_MODULES, packageDir);
    if (
      !relativePackageDir ||
      relativePackageDir.startsWith(`..${path.sep}`) ||
      path.isAbsolute(relativePackageDir)
    ) {
      throw new Error(`Refusing to copy dependency outside node_modules: ${packageDir}`);
    }

    const packageJson = JSON.parse(
      await fs.readFile(path.join(packageDir, 'package.json'), 'utf8'),
    );
    await copyPackageWithoutNestedDependencies(
      packageDir,
      path.join(BUNDLE_DIR, 'node_modules', relativePackageDir),
      packageJson.name,
    );
    copiedPackages.add(packageKey);

    for (const dependencyName of Object.keys(packageJson.dependencies || {})) {
      queue.push({ name: dependencyName, issuerDir: packageDir });
    }
  }

  return copiedPackages.size;
}

async function findInstalledPackage(packageName, issuerDir) {
  let currentDir = issuerDir;
  const packagePathParts = packageName.split('/');

  while (true) {
    const candidate = path.join(currentDir, 'node_modules', ...packagePathParts);
    try {
      await fs.access(path.join(candidate, 'package.json'));
      return candidate;
    } catch {
      const parentDir = path.dirname(currentDir);
      if (parentDir === currentDir) {
        return undefined;
      }
      currentDir = parentDir;
    }
  }
}

async function copyPackageWithoutNestedDependencies(sourceDir, destinationDir, packageName) {
  await fs.cp(sourceDir, destinationDir, {
    recursive: true,
    filter(sourcePath) {
      const relativePath = path.relative(sourceDir, sourcePath);
      if (
        relativePath === 'node_modules' ||
        relativePath.startsWith(`node_modules${path.sep}`)
      ) {
        return false;
      }

      if (packageName === '@serialport/bindings-cpp') {
        const pathParts = relativePath.split(path.sep);
        if (
          pathParts[0] === 'prebuilds' &&
          pathParts.length >= 2 &&
          !SERIALPORT_PREBUILD_TARGETS.has(pathParts[1])
        ) {
          return false;
        }
      }

      // ssh2's compiled crypto binding is optional and platform-specific.
      // Omitting the local build lets ssh2 use its supported pure-JS fallback.
      if (
        packageName === 'ssh2' &&
        (
          relativePath === path.join('lib', 'protocol', 'crypto', 'build') ||
          relativePath.startsWith(`${path.join('lib', 'protocol', 'crypto', 'build')}${path.sep}`)
        )
      ) {
        return false;
      }

      return true;
    },
  });
}

async function createEntryScripts() {
  const launchScript = `#!/usr/bin/env node
'use strict';

const { runCli } = require('./aily-connector.js');

runCli(process.argv).catch(error => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write('aily-connector: ' + message + '\\n');
  process.exitCode = 1;
});
`;
  const libraryScript = `'use strict';

module.exports = require('./aily-connector.js').library;
`;
  const launchScriptPath = path.join(BUNDLE_DIR, 'index.js');

  await Promise.all([
    fs.writeFile(launchScriptPath, launchScript),
    fs.writeFile(path.join(BUNDLE_DIR, 'library.js'), libraryScript),
  ]);
  if (process.platform !== 'win32') {
    await fs.chmod(launchScriptPath, 0o755);
  }
}

async function createPackageJson() {
  const projectPackageJson = JSON.parse(
    await fs.readFile(path.join(PROJECT_ROOT, 'package.json'), 'utf8'),
  );
  const dependencies = Object.fromEntries(
    RUNTIME_PACKAGES.map(name => [name, projectPackageJson.dependencies[name]]),
  );
  const bundlePackageJson = {
    name: projectPackageJson.name,
    version: projectPackageJson.version,
    description: projectPackageJson.description,
    license: projectPackageJson.license,
    main: 'library.js',
    bin: {
      'aily-connector': 'index.js',
    },
    engines: {
      node: projectPackageJson.engines?.node || '>=20',
    },
    dependencies,
    bundledDependencies: RUNTIME_PACKAGES,
  };

  await fs.writeFile(
    path.join(BUNDLE_DIR, 'package.json'),
    `${JSON.stringify(bundlePackageJson, null, 2)}\n`,
  );
}

async function getBundleStats(directory) {
  let totalSize = 0;
  let fileCount = 0;

  for (const item of await fs.readdir(directory, { withFileTypes: true })) {
    const itemPath = path.join(directory, item.name);
    if (item.isDirectory()) {
      const childStats = await getBundleStats(itemPath);
      totalSize += childStats.totalSize;
      fileCount += childStats.fileCount;
    } else {
      totalSize += (await fs.stat(itemPath)).size;
      fileCount += 1;
    }
  }

  return { totalSize, fileCount };
}

function formatBytes(bytes) {
  return bytes >= 1024 * 1024
    ? `${(bytes / 1024 / 1024).toFixed(2)} MB`
    : `${(bytes / 1024).toFixed(1)} KB`;
}

bundleMinified();
