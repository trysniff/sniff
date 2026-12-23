'use strict';

const fs = require('fs');
const path = require('path');

// On Windows, Node.js/libuv `fs.readdirSync("Z:/")` throws ENOENT on a bare
// `subst` drive root even though `fs.readdirSync(".")` succeeds when cwd is
// that drive root. Normalize that exact case before loading TypeScript so
// root `tsconfig.json` files using `"include": [...]` discover all sources.
if (process.platform === 'win32') {
  const originalReaddirSync = fs.readdirSync;
  fs.readdirSync = function patchedReaddirSync(targetPath, options) {
    try {
      return originalReaddirSync.call(this, targetPath, options);
    } catch (error) {
      if (
        error &&
        error.code === 'ENOENT' &&
        typeof targetPath === 'string' &&
        /^[A-Za-z]:[\\/]$/.test(targetPath)
      ) {
        const cwd = process.cwd();
        if (
          cwd.length <= 3 &&
          cwd.slice(0, 2).toLowerCase() === targetPath.slice(0, 2).toLowerCase()
        ) {
          return originalReaddirSync.call(this, '.', options);
        }
      }
      throw error;
    }
  };
}

const SCHEMA_VERSION = 2;
const SOURCE_EXTENSIONS = [
  '.cjs',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.mts',
  '.ts',
  '.tsx',
];

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

function readJson(file, label) {
  let bytes;
  try {
    bytes = fs.readFileSync(file);
  } catch (error) {
    fail(`failed to read ${label}: ${error.message}`);
  }
  if (bytes.length > 16 * 1024 * 1024) {
    fail(`${label} exceeds 16777216 bytes`);
  }
  try {
    return JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    fail(`failed to parse ${label}: ${error.message}`);
  }
}

if (process.argv.length !== 4) {
  fail('usage: node typescript-project-model.js <typescript.js> <input.json>');
}

const typescriptPath = path.resolve(process.argv[2]);
const inputPath = path.resolve(process.argv[3]);
const input = readJson(inputPath, 'project-model input');
const root = fs.realpathSync(process.cwd());
const ts = require(typescriptPath);

function sortedUnique(values) {
  return [...new Set(values)].sort();
}

function safeInputPath(value, label) {
  if (typeof value !== 'string' || value.length === 0 || value.includes('\\') || path.isAbsolute(value)) {
    fail(`${label} is not a canonical repository path`);
  }
  const segments = value.split('/');
  if (segments.some((segment) => segment.length === 0 || segment === '.' || segment === '..')) {
    fail(`${label} is not a canonical repository path`);
  }
  return value;
}

function repositoryPath(absolute, label) {
  const resolved = path.resolve(absolute);
  const relative = path.relative(root, resolved);
  if (relative === '' || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    fail(`${label} escaped the repository root: ${resolved}`);
  }
  return relative.split(path.sep).join('/');
}

function repositoryPathOrRoot(absolute, label) {
  const resolved = path.resolve(absolute);
  const relative = path.relative(root, resolved);
  if (relative === '') {
    return '<repo>';
  }
  return `<repo>/${repositoryPath(resolved, label)}`;
}

function normalizeCompilerValue(value, label) {
  if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    return value;
  }
  if (typeof value === 'string') {
    if (!path.isAbsolute(value)) {
      return value;
    }
    return repositoryPathOrRoot(value, label);
  }
  if (Array.isArray(value)) {
    return value.map((item, index) => normalizeCompilerValue(item, `${label}[${index}]`));
  }
  if (typeof value === 'object') {
    const normalized = {};
    for (const key of Object.keys(value).sort()) {
      const item = value[key];
      if (item !== undefined) {
        normalized[key] = normalizeCompilerValue(item, `${label}.${key}`);
      }
    }
    return normalized;
  }
  fail(`${label} contains unsupported compiler data`);
}

function diagnosticRecord(diagnostic) {
  const record = {
    category: ts.DiagnosticCategory[diagnostic.category].toLowerCase(),
    code: diagnostic.code,
    message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n'),
  };
  if (diagnostic.file) {
    record.file = repositoryPath(diagnostic.file.fileName, 'diagnostic file');
  }
  if (diagnostic.start !== undefined) {
    record.start = diagnostic.start;
  }
  if (diagnostic.length !== undefined) {
    record.length = diagnostic.length;
  }
  return record;
}

function isSourceFile(repositoryPathValue) {
  const lower = repositoryPathValue.toLowerCase();
  return SOURCE_EXTENSIONS.some((extension) => lower.endsWith(extension));
}

if (!input || input.schemaVersion !== SCHEMA_VERSION || !Array.isArray(input.configs) || !Array.isArray(input.sourceFiles)) {
  fail('project-model input contract changed');
}

const inputConfigs = sortedUnique(input.configs.map((value) => safeInputPath(value, 'config path')));
const sourceFiles = sortedUnique(input.sourceFiles.map((value) => safeInputPath(value, 'source path')));
if (sourceFiles.some((value) => !isSourceFile(value))) {
  fail('project-model input contains a non-TypeScript/JavaScript source');
}
const sourceFileSet = new Set(sourceFiles);

const projects = new Map();
const queue = inputConfigs.slice();

function parseProject(configRepositoryPath) {
  const configAbsolute = path.join(root, ...configRepositoryPath.split('/'));
  const configReads = new Set();
  const diagnostics = [];
  const host = {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic(diagnostic) {
      diagnostics.push(diagnostic);
    },
    readFile(fileName) {
      const resolved = path.resolve(fileName);
      const relative = path.relative(root, resolved);
      if (relative === '' || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
        return undefined;
      }
      const content = ts.sys.readFile(fileName);
      if (content !== undefined && resolved.toLowerCase().endsWith('.json')) {
        configReads.add(repositoryPath(resolved, 'compiler configuration read'));
      }
      return content;
    },
  };
  const parsed = ts.getParsedCommandLineOfConfigFile(configAbsolute, {}, host);
  if (!parsed) {
    fail(`TypeScript did not return a parsed project for ${configRepositoryPath}`);
  }
  diagnostics.push(...parsed.errors);
  const references = sortedUnique((parsed.projectReferences || []).map((reference) => {
    return repositoryPath(ts.resolveProjectReferencePath(reference), 'project reference');
  }));
  const selected = sortedUnique(parsed.fileNames
    .map((fileName) => repositoryPath(fileName, 'compiler-selected source'))
    .filter((value) => isSourceFile(value) && sourceFileSet.has(value)));
  return {
    configPath: configRepositoryPath,
    configReads: sortedUnique(configReads),
    diagnostics: diagnostics.map(diagnosticRecord).sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right))),
    effectiveOptions: normalizeCompilerValue(parsed.options, 'compiler options'),
    references,
    selectedSourceFiles: selected,
  };
}

while (queue.length > 0) {
  const config = queue.shift();
  if (projects.has(config)) {
    continue;
  }
  const project = parseProject(config);
  projects.set(config, project);
  for (const reference of project.references) {
    if (!projects.has(reference)) {
      queue.push(reference);
    }
  }
  queue.sort();
}

function closureFor(rootConfig) {
  const closure = new Set();
  const pending = [rootConfig];
  while (pending.length > 0) {
    const current = pending.pop();
    if (closure.has(current)) {
      continue;
    }
    closure.add(current);
    const project = projects.get(current);
    if (!project) {
      fail(`project reference ${current} was not parsed`);
    }
    for (const reference of project.references) {
      pending.push(reference);
    }
  }
  return sortedUnique(closure);
}

function looseSourceWorld(looseSources) {
  const hasJavaScript = looseSources.some((value) => {
    const lower = value.toLowerCase();
    return lower.endsWith('.js') || lower.endsWith('.jsx') || lower.endsWith('.mjs') || lower.endsWith('.cjs');
  });
  const hasJsx = looseSources.some((value) => {
    const lower = value.toLowerCase();
    return lower.endsWith('.jsx') || lower.endsWith('.tsx');
  });
  const compilerOptions = {
    noEmit: true,
    ...(hasJavaScript ? { allowJs: true, checkJs: false } : {}),
    ...(hasJsx ? { jsx: 'preserve' } : {}),
  };
  const synthetic = {
    compilerOptions,
    files: looseSources,
  };
  const virtualConfig = path.join(root, '.sniff-typescript-loose-project.json');
  const parsed = ts.parseJsonConfigFileContent(synthetic, ts.sys, root, undefined, virtualConfig);
  const selected = sortedUnique(parsed.fileNames
    .map((fileName) => repositoryPath(fileName, 'loose compiler-selected source'))
    .filter((value) => isSourceFile(value) && sourceFileSet.has(value)));
  return {
    configClosure: [],
    diagnostics: parsed.errors.map(diagnosticRecord).sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right))),
    inferred: true,
    projects: [{
      configPath: null,
      configReads: [],
      diagnostics: [],
      effectiveOptions: normalizeCompilerValue(parsed.options, 'loose compiler options'),
      references: [],
      selectedSourceFiles: selected,
    }],
    rootConfig: null,
    rootSourceFiles: looseSources,
    selectedSourceFiles: selected,
  };
}

function isRecoverableConfigDiagnostic(diag) {
  // Missing external npm package in "extends" (e.g. @tsconfig/esm, expo/tsconfig.base)
  // when node_modules is not installed. Still fail closed on missing local relative paths.
  if (diag.code === 6053 && typeof diag.message === 'string') {
    const match = diag.message.match(/^File '([^']+)' not found\.$/);
    if (match) {
      const target = match[1];
      if (
        !target.startsWith('./') &&
        !target.startsWith('../') &&
        !target.startsWith('/') &&
        !isSourceFile(target)
      ) {
        return true;
      }
    }
  }
  // Missing framework-generated config (e.g. .nuxt/tsconfig.server.json,
  // .svelte-kit/tsconfig.json, .next/types) when framework codegen has not been run.
  if (
    diag.code === 5083 &&
    typeof diag.message === 'string' &&
    /[\\/](\.nuxt|\.svelte-kit|\.next|\.astro|\.expo|\.wxt|\.output|dist|build)[\\/]/i.test(
      diag.message,
    )
  ) {
    return true;
  }
  // Newer TypeScript 5.7+ compiler options or lib/target/module enum values (e.g. ES2024,
  // erasableSyntaxOnly) unsupported by the pinned TypeScript version, or empty configs
  // whose includes matched only excluded test/generated directories.
  if (
    diag.code === 6046 ||
    diag.code === 5023 ||
    diag.code === 5098 ||
    diag.code === 5109 ||
    diag.code === 5110 ||
    diag.code === 18003
  ) {
    return true;
  }
  return false;
}

const degradedConfigs = new Set();
let changed = true;
while (changed) {
  changed = false;
  for (const [config, project] of projects.entries()) {
    if (degradedConfigs.has(config)) {
      continue;
    }
    const recoverableSelf =
      project.diagnostics.length > 0 &&
      project.diagnostics.every(isRecoverableConfigDiagnostic);
    const referencesDegraded = project.references.some((ref) => degradedConfigs.has(ref));
    const extendsDegraded = project.configReads.some(
      (read) => read !== config && degradedConfigs.has(read),
    );
    if (recoverableSelf || referencesDegraded || extendsDegraded) {
      degradedConfigs.add(config);
      changed = true;
    }
  }
}
for (const config of degradedConfigs) {
  projects.delete(config);
}

let worlds;
if (projects.size === 0) {
  if (sourceFiles.length === 0) {
    worlds = [];
  } else {
    worlds = [looseSourceWorld(sourceFiles)];
  }
} else {
  const referenced = new Set([...projects.values()].flatMap((project) => project.references));
  const extended = new Set([...projects.values()].flatMap((project) => {
    return project.configReads.filter((config) => config !== project.configPath && projects.has(config));
  }));
  const roots = [...projects.keys()]
    .filter((config) => !referenced.has(config) && !extended.has(config))
    .sort();
  if (roots.length === 0) {
    fail('TypeScript project-reference graph has no root project');
  }
  worlds = roots.map((rootConfig) => {
    const closure = closureFor(rootConfig);
    const worldProjects = closure.map((config) => projects.get(config));
    return {
      configClosure: closure,
      diagnostics: worldProjects.flatMap((project) => project.diagnostics),
      inferred: false,
      projects: worldProjects,
      rootConfig,
      rootSourceFiles: sortedUnique(worldProjects.flatMap((project) => project.selectedSourceFiles)),
      selectedSourceFiles: sortedUnique(worldProjects.flatMap((project) => project.selectedSourceFiles)),
    };
  });
  const configuredSources = new Set(worlds.flatMap((world) => world.selectedSourceFiles));
  const looseSources = sourceFiles.filter((source) => !configuredSources.has(source));
  if (looseSources.length > 0) {
    worlds.push(looseSourceWorld(looseSources));
  }
}

for (const world of worlds) {
  const selected = new Set(world.selectedSourceFiles);
  world.ignoredSourceFiles = sourceFiles.filter((source) => !selected.has(source));
}

process.stdout.write(`${JSON.stringify({
  schemaVersion: SCHEMA_VERSION,
  typescriptVersion: ts.version,
  worlds,
  degradedConfigs: sortedUnique(degradedConfigs),
})}\n`);
