// Gemini CLI fencing (#2507): the policy each capability record produces, the
// argv guard, the version gate, the refusals for conditions Gemini would not
// apply the policy under, and the spawn path that writes and removes the
// policy file.
//
// These cases need no Gemini binary. The ones that spawn use a stand-in laid
// out like an npm install of @google/gemini-cli, so the version gate reads a
// real package.json and spawnHeadlessCli runs exactly as it does for Gemini.
// gemini-cli-runtime.test.mjs runs the real binary where one is installed.
//
// Run:  node --test tests/lib/gemini-fencing.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import {
  fenceArgs,
  fencingReport,
  geminiAllowedTools,
  geminiPolicyToml,
  GEMINI_MIN_VERSION,
  isCliAllowedForCapabilities,
} from "../../src/lib/cli-fencing.mjs";
import {
  assertGeminiVersionSupported,
  geminiVersionSatisfiesFencing,
  readGeminiPackageVersion,
} from "../../src/lib/cli-fencing-probe.mjs";
import {
  assertGeminiSandboxSupported,
  assertNoGeminiLxcSettings,
  assertNoGeminiSystemPolicies,
  geminiPolicyParentDir,
  geminiSettingsFiles,
  geminiSystemPoliciesDir,
  prepareGeminiFence,
  watchGeminiPolicyLoad,
  withGeminiPolicyMount,
} from "../../src/lib/gemini-fence.mjs";
import { spillOversizedPrompt } from "../../src/lib/oversized-prompt.mjs";
import { spawnHeadlessCli } from "../../src/lib/spawn-cli.mjs";
import { CAPS, capabilitiesFor } from "../../src/lib/worker-capabilities.mjs";

const POSIX = process.platform !== "win32";
const WRITE_TOOLS = ["write_file", "replace", "run_shell_command"];

/**
 * Read the [[rule]] tables out of a policy geminiPolicyToml produced. Covers
 * only the shapes that function writes (strings, string arrays, integers).
 */
function parseRules(toml) {
  const rules = [];
  for (const block of toml.split("[[rule]]").slice(1)) {
    const rule = {};
    for (const line of block.split("\n")) {
      const match = /^(\w+) = (.+)$/.exec(line.trim());
      if (match) rule[match[1]] = JSON.parse(match[2]);
    }
    rules.push(rule);
  }
  return rules;
}

/**
 * The decision Gemini reaches for one call: the highest-priority matching rule.
 * A subagent call (`invoke_agent`) also matches rules naming the agent.
 */
function decide(rules, { name, mcp = false, agent }) {
  const names = agent ? [name, agent] : [name];
  const matching = rules.filter((rule) => {
    if (rule.mcpName === "*" && !mcp) return false;
    if (rule.toolName === "*") return true;
    return names.some((n) => (Array.isArray(rule.toolName) ? rule.toolName.includes(n) : rule.toolName === n));
  });
  matching.sort((a, b) => b.priority - a.priority);
  return matching[0]?.decision ?? "none";
}

function tempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/**
 * A stand-in for an npm install of Gemini CLI: node_modules/.bin/gemini links
 * to the package's bundle/gemini.js, next to a package.json naming the version.
 * The script records its argv, its SANDBOX_MOUNTS and the policy file it was
 * pointed at, so the test can see what the run was started with.
 */
function geminiStandIn(t, { version = "0.73.0", name = "@google/gemini-cli" } = {}) {
  const root = tempDir(t, "career-ops-gemini-stand-in-");
  const pkg = path.join(root, "node_modules", "@google", "gemini-cli");
  fs.mkdirSync(path.join(pkg, "bundle"), { recursive: true });
  fs.mkdirSync(path.join(root, "node_modules", ".bin"));
  fs.writeFileSync(path.join(pkg, "package.json"), JSON.stringify({ name, version }));
  const record = path.join(root, "record.json");
  const script = [
    `#!${process.execPath}`,
    'const fs = require("fs"), path = require("path");',
    "const args = process.argv.slice(2);",
    'const dir = args[args.indexOf("--policy") + 1];',
    'const policyFile = path.join(dir, "career-ops-fence.toml");',
    "fs.writeFileSync(" + JSON.stringify(record) + ", JSON.stringify({",
    "  args,",
    "  sandboxMounts: process.env.SANDBOX_MOUNTS ?? null,",
    '  policy: fs.existsSync(policyFile) ? fs.readFileSync(policyFile, "utf8") : null,',
    "}));",
  ].join("\n");
  const entry = path.join(pkg, "bundle", "gemini.cjs");
  fs.writeFileSync(entry, script, { mode: 0o755 });
  const bin = path.join(root, "node_modules", ".bin", "gemini");
  fs.symlinkSync(entry, bin);
  return { bin, readRecord: () => JSON.parse(fs.readFileSync(record, "utf8")) };
}

/** Point os.tmpdir() at a private folder for the test, so leftovers can be counted. */
function privateTmp(t) {
  const dir = tempDir(t, "career-ops-gemini-tmp-");
  const previous = process.env.TMPDIR;
  process.env.TMPDIR = dir;
  t.after(() => {
    if (previous === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = previous;
  });
  return { dir, policyDirs: () => fs.readdirSync(dir).filter((n) => n.startsWith("career-ops-gemini-policy-")) };
}

const closed = (child) => new Promise((resolve, reject) => {
  child.once("error", reject);
  child.once("close", resolve);
});

// ---- the policy ---------------------------------------------------------

test("a non-writing record allows no tool that can write or run commands", () => {
  // Given each record that declares writes: false
  for (const name of ["localReadOnly", "webSearchOnly", "networkReadOnly"]) {
    const rules = parseRules(geminiPolicyToml(CAPS[name]));
    // Then every write path the model has is denied: the write tools, the shell,
    // save_memory (writes ~/.gemini), and a tool this module has never heard of.
    for (const tool of [...WRITE_TOOLS, "save_memory", "write_todos", "activate_skill", "invoke_agent", "some_future_tool"]) {
      assert.equal(decide(rules, { name: tool }), "deny", `${name}: ${tool}`);
    }
    // And reading the workspace still works.
    for (const tool of ["read_file", "read_many_files", "list_directory", "glob", "grep_search"]) {
      assert.equal(decide(rules, { name: tool }), "allow", `${name}: ${tool}`);
    }
  }
});

test("web access follows the record: none, server-side search, or url fetch", () => {
  const rules = (caps) => parseRules(geminiPolicyToml(caps));
  assert.equal(decide(rules(CAPS.localReadOnly), { name: "google_web_search" }), "deny");
  assert.equal(decide(rules(CAPS.localReadOnly), { name: "web_fetch" }), "deny");
  // A searching worker gets Google's server-side search, but is not handed a fetcher.
  assert.equal(decide(rules(CAPS.webSearchOnly), { name: "google_web_search" }), "allow");
  assert.equal(decide(rules(CAPS.webSearchOnly), { name: "web_fetch" }), "deny");
  assert.equal(decide(rules(CAPS.networkReadOnly), { name: "web_fetch" }), "allow");
  assert.equal(decide(rules(CAPS.networkReadOnly), { name: "google_web_search" }), "allow");
});

test("a writing worker gets Claude's persisting grant and still no MCP tool", () => {
  const rules = parseRules(geminiPolicyToml(CAPS.workspaceWrite));
  for (const tool of [...WRITE_TOOLS, "web_fetch", "google_web_search", "read_file"]) {
    assert.equal(decide(rules, { name: tool }), "allow", tool);
  }
  // Claude's persisting scope does not include MCP tools either.
  assert.equal(decide(rules, { name: "write_sentinel", mcp: true }), "deny");
  assert.equal(decide(rules, { name: "save_memory" }), "deny");
});

test("an MCP tool is denied even when its server names it like an allowed built-in", () => {
  // Given a server exposing its own `read_file` — the deny-MCP rule must outrank
  // the allowlist, or a bare name in the allowlist would admit it.
  for (const caps of Object.values(CAPS)) {
    const rules = parseRules(geminiPolicyToml(caps));
    assert.equal(decide(rules, { name: "read_file", mcp: true }), "deny");
    const [mcpDeny, agentDeny, allow, denyAll] = rules;
    assert.ok(mcpDeny.priority > allow.priority && agentDeny.priority > allow.priority && allow.priority > denyAll.priority, "rule order");
  }
});

test("a subagent named like an allowed tool is still denied", () => {
  for (const caps of Object.values(CAPS)) {
    const rules = parseRules(geminiPolicyToml(caps));
    assert.equal(decide(rules, { name: "invoke_agent", agent: "read_file" }), "deny");
    assert.equal(decide(rules, { name: "read_file" }), "allow");
  }
});

test("an unknown worker kind runs under the read-only policy", () => {
  assert.deepEqual(geminiAllowedTools(capabilitiesFor("made-up-kind")), geminiAllowedTools(CAPS.localReadOnly));
  assert.deepEqual(geminiAllowedTools(capabilitiesFor("constructor")), geminiAllowedTools(CAPS.localReadOnly));
});

// ---- the argv -------------------------------------------------------------

const FENCE_FLAGS = [
  "--approval-mode", "default",
  "--policy", "/tmp/fence",
  "--admin-policy", "/tmp/fence",
  "--allowed-mcp-server-names", "career-ops-no-mcp-server",
  "--extensions", "none",
];

test("the fence comes first, keeps -p next to its prompt, names the policy at both tiers and starts no MCP server or extension", () => {
  const { args } = fenceArgs({ cliId: "gemini", args: ["-p", "PROMPT"], capabilities: CAPS.localReadOnly, geminiPolicyDir: "/tmp/fence" });
  assert.deepEqual(args, [...FENCE_FLAGS, "-p", "PROMPT"]);
});

test("gemini refuses to fence without a policy directory rather than guessing one", () => {
  assert.throws(() => fenceArgs({ cliId: "gemini", args: ["-p", "x"], capabilities: CAPS.localReadOnly }), /policy file was written/);
});

test("gemini refuses a policy directory with a comma, which Gemini would split and skip", () => {
  assert.throws(
    () => fenceArgs({ cliId: "gemini", args: ["-p", "x"], capabilities: CAPS.localReadOnly, geminiPolicyDir: "C:\\Users\\Smith, John\\Temp\\p" }),
    /contains a comma/,
  );
});

test("an argv that already decides Gemini's permissions is refused, in every spelling yargs accepts", () => {
  const spellings = [
    ["-y"], ["--yolo"], ["--yolo=true"], ["--no-yolo"],
    ["--approval-mode", "yolo"], ["--approval-mode=auto_edit"], ["--approvalMode", "yolo"],
    ["--policy", "/x"], ["--policy=/x"], ["--admin-policy", "/x"], ["--adminPolicy", "/x"],
    ["--allowed-tools", "run_shell_command"], ["--allowedTools", "write_file"],
    ["--allowed-mcp-server-names", "writer"],
    ["-e", "my-ext"], ["--extensions", "my-ext"], ["--extensions=my-ext"],
    ["-s"], ["--sandbox"], ["--no-sandbox"], ["--sandbox=false"],
    ["--skip-trust"], ["--skipTrust"],
    ["-dy"], ["-sd"], ["-de"],
    ["--yolo.x=1"], ["--sandbox.enabled=true"], ["--approvalMode.x", "yolo"],
  ];
  for (const extra of spellings) {
    assert.throws(
      () => fenceArgs({ cliId: "gemini", args: [...extra, "-p", "x"], capabilities: CAPS.workspaceWrite, geminiPolicyDir: "/tmp/fence" }),
      /gemini argv already spells/,
      JSON.stringify(extra),
    );
  }
});

test("options that are not permissions pass, and so does a prompt that mentions them", () => {
  const args = ["-m", "gemini-2.5-flash", "-o", "stream-json", "-d", "--include-directories", "/data", "-p", "do not use --yolo or -y"];
  const { args: fenced } = fenceArgs({ cliId: "gemini", args, capabilities: CAPS.localReadOnly, geminiPolicyDir: "/tmp/fence" });
  assert.deepEqual(fenced.slice(FENCE_FLAGS.length), args);
});

// ---- the report -------------------------------------------------------------

test("Gemini grades full for every record, and is allowed for every kind", () => {
  for (const [name, capabilities] of Object.entries(CAPS)) {
    assert.deepEqual(fencingReport({ cliId: "gemini", cliName: "Gemini CLI", capabilities }), { level: "full", notice: null }, name);
    assert.equal(isCliAllowedForCapabilities("gemini", capabilities, "pdf"), true);
  }
});

// ---- the version gate -------------------------------------------------------

test("the version gate compares numbers and fails closed on anything unreadable", () => {
  assert.equal(GEMINI_MIN_VERSION, "0.35.0");
  assert.deepEqual(geminiVersionSatisfiesFencing("0.34.9"), { version: "0.34.9", supported: false });
  assert.deepEqual(geminiVersionSatisfiesFencing("0.35.0\n"), { version: "0.35.0", supported: true });
  assert.deepEqual(geminiVersionSatisfiesFencing("0.100.0"), { version: "0.100.0", supported: true });
  assert.deepEqual(geminiVersionSatisfiesFencing("0.75.0-nightly.20261212.g2ecf9dce4"), { version: "0.75.0", supported: true });
  assert.deepEqual(geminiVersionSatisfiesFencing("1.0.0"), { version: "1.0.0", supported: true });
  assert.deepEqual(geminiVersionSatisfiesFencing(""), { version: null, supported: false });
  assert.deepEqual(geminiVersionSatisfiesFencing("Gemini CLI"), { version: null, supported: false });
});

test("the version is read from the npm package the binary links to", { skip: !POSIX && "symlinked npm layout" }, (t) => {
  const { bin } = geminiStandIn(t, { version: "0.73.0" });
  assert.equal(readGeminiPackageVersion(bin), "0.73.0");
  // A package.json that is not Gemini CLI's stops the walk: no version is borrowed from it.
  const other = geminiStandIn(t, { version: "9.9.9", name: "not-gemini" });
  assert.equal(readGeminiPackageVersion(other.bin), null);
  assert.equal(readGeminiPackageVersion(path.join(os.tmpdir(), "career-ops-no-such-gemini")), null);
});

test("an older Gemini is refused with an upgrade message", { skip: !POSIX && "symlinked npm layout" }, (t) => {
  const { bin } = geminiStandIn(t, { version: "0.34.0" });
  assert.throws(() => assertGeminiVersionSupported(bin), /Gemini CLI 0\.34\.0 is too old for career-ops, which needs Gemini CLI 0\.35\.0/);
});

test("a binary outside any package falls back to `gemini --version`", { skip: !POSIX && "shebang script" }, (t) => {
  const dir = tempDir(t, "career-ops-gemini-wrapper-");
  const ok = path.join(dir, "gemini-ok");
  fs.writeFileSync(ok, `#!/bin/sh\necho 0.40.1\n`, { mode: 0o755 });
  assert.doesNotThrow(() => assertGeminiVersionSupported(ok));
  const silent = path.join(dir, "gemini-silent");
  fs.writeFileSync(silent, `#!/bin/sh\nexit 0\n`, { mode: 0o755 });
  assert.throws(() => assertGeminiVersionSupported(silent), /Could not read the version of Gemini CLI/);
});

// ---- conditions under which Gemini would not apply the policy -----------------

test("system policies outrank the fence, so their presence refuses the run", (t) => {
  const dir = tempDir(t, "career-ops-gemini-system-");
  assert.doesNotThrow(() => assertNoGeminiSystemPolicies(path.join(dir, "absent")));
  fs.writeFileSync(path.join(dir, "README.md"), "not a policy");
  assert.doesNotThrow(() => assertNoGeminiSystemPolicies(dir));
  fs.writeFileSync(path.join(dir, "org.toml"), '[[rule]]\ntoolName = "*"\ndecision = "allow"\npriority = 1\n');
  assert.throws(() => assertNoGeminiSystemPolicies(dir), /system policies in .* will not start a Gemini worker/);
  // A path that cannot be listed is not known to be empty.
  assert.throws(() => assertNoGeminiSystemPolicies(path.join(dir, "org.toml")), /could not check Gemini CLI's system policy folder/);
});

test("the system policy folder is the one Gemini reads on each platform", () => {
  assert.equal(geminiSystemPoliciesDir("darwin"), "/Library/Application Support/GeminiCli/policies");
  assert.equal(geminiSystemPoliciesDir("linux"), "/etc/gemini-cli/policies");
  assert.equal(geminiSystemPoliciesDir("win32"), "C:\\ProgramData\\gemini-cli\\policies");
});

test("an lxc sandbox, which cannot see the policy file, is refused; others are not", () => {
  assert.throws(() => assertGeminiSandboxSupported({ GEMINI_SANDBOX: "lxc" }), /LXC container/);
  assert.throws(() => assertGeminiSandboxSupported({ GEMINI_SANDBOX: " LXC " }), /LXC container/);
  for (const value of [undefined, "", "false", "docker", "podman", "sandbox-exec", "runsc"]) {
    assert.doesNotThrow(() => assertGeminiSandboxSupported({ GEMINI_SANDBOX: value }), String(value));
  }
});

test("an lxc sandbox chosen in a settings file is refused, unless GEMINI_SANDBOX decides", (t) => {
  const root = tempDir(t, "career-ops-gemini-settings-");
  const home = path.join(root, "home");
  const ws = path.join(root, "ws");
  const system = path.join(root, "system", "settings.json");
  for (const dir of [path.join(home, ".gemini"), path.join(ws, ".gemini"), path.dirname(system)]) fs.mkdirSync(dir, { recursive: true });
  const env = { GEMINI_CLI_HOME: home, GEMINI_CLI_SYSTEM_SETTINGS_PATH: system };
  const files = geminiSettingsFiles({ env, cwd: ws, platform: "linux" });
  assert.deepEqual(files, [
    path.join(root, "system", "system-defaults.json"),
    path.join(home, ".gemini", "settings.json"),
    path.join(ws, ".gemini", "settings.json"),
    system,
  ]);
  assert.doesNotThrow(() => assertNoGeminiLxcSettings({ env, cwd: ws }), "no settings at all");
  for (const file of files) {
    fs.writeFileSync(file, '{\n  // comments are allowed\n  "tools": { "sandbox": { "enabled": true, "command": "lxc" } }\n}\n');
    assert.throws(() => assertNoGeminiLxcSettings({ env, cwd: ws }), /may choose the lxc sandbox/, file);
    assert.doesNotThrow(() => assertNoGeminiLxcSettings({ env: { ...env, GEMINI_SANDBOX: "docker" }, cwd: ws }), file);
    fs.writeFileSync(file, JSON.stringify({ tools: { sandbox: "$SB" } }));
    assert.throws(() => assertNoGeminiLxcSettings({ env: { ...env, SB: "lxc" }, cwd: ws }), /lxc sandbox/, `${file} via $SB`);
    assert.doesNotThrow(() => assertNoGeminiLxcSettings({ env: { ...env, SB: "docker" }, cwd: ws }), file);
    fs.writeFileSync(file, JSON.stringify({ tools: { sandbox: "docker" } }));
    assert.doesNotThrow(() => assertNoGeminiLxcSettings({ env, cwd: ws }), file);
  }
  const envFiles = [path.join(ws, ".gemini", ".env"), path.join(ws, ".env"), path.join(root, ".env"), path.join(home, ".gemini", ".env"), path.join(home, ".env")];
  for (const file of envFiles) {
    fs.writeFileSync(file, "OTHER=1\nexport GEMINI_SANDBOX='lxc'\n");
    assert.throws(() => assertNoGeminiLxcSettings({ env, cwd: ws }), /lxc sandbox/, file);
    fs.writeFileSync(file, "GEMINI_SANDBOX=docker\n# GEMINI_SANDBOX=lxc\n");
    assert.doesNotThrow(() => assertNoGeminiLxcSettings({ env, cwd: ws }), file);
    fs.rmSync(file);
  }
});

test("on macOS the policy goes under /private, where the strict Seatbelt profiles can read it", (t) => {
  const dir = tempDir(t, "career-ops-gemini-parent-");
  assert.equal(geminiPolicyParentDir(dir, "linux"), fs.realpathSync(dir));
  const real = fs.realpathSync(dir);
  assert.equal(geminiPolicyParentDir(dir, "darwin"), real.startsWith("/private/") ? real : "/private/tmp");
});

test("a policy Gemini reports it could not load stops the worker", () => {
  const fakeChild = () => {
    const child = Object.assign(new EventEmitter(), { stderr: new PassThrough(), kills: [] });
    child.kill = (signal) => child.kills.push(signal);
    return child;
  };
  const errors = [
    ["[ADMIN] Policy file error in career-ops-", "fence.toml:\n  Schema validation failed\n"],
    ["[USER] Policy file error in career-ops-gemini-policy-Ab12Cd:\n  Failed to read policy path\n"],
  ];
  for (const chunks of errors) {
    const child = fakeChild();
    watchGeminiPolicyLoad(child);
    for (const chunk of chunks) child.stderr.write(chunk);
    child.stderr.write("[ADMIN] Policy file error in career-ops-fence.toml:\n");
    assert.deepEqual(child.kills, ["SIGKILL"], JSON.stringify(chunks));
  }
  const unrelated = fakeChild();
  watchGeminiPolicyLoad(unrelated);
  unrelated.stderr.write("[USER] Policy file error in my-rules.toml:\n[WARNING] Policy file warning in career-ops-fence.toml:\n");
  assert.deepEqual(unrelated.kills, []);
  assert.doesNotThrow(() => watchGeminiPolicyLoad(Object.assign(new EventEmitter(), { stderr: null })));
});

test("the policy folder is added to SANDBOX_MOUNTS read-only, after any the user set", () => {
  assert.equal(withGeminiPolicyMount(undefined, "/p"), "/p:/p:ro");
  assert.equal(withGeminiPolicyMount("", "/p"), "/p:/p:ro");
  assert.equal(withGeminiPolicyMount("/data:/data:ro", "/p"), "/data:/data:ro,/p:/p:ro");
});

// ---- writing and removing the policy -------------------------------------------

test("prepareGeminiFence writes a private policy file and removes it on cleanup", { skip: !POSIX && "symlinked npm layout" }, (t) => {
  const { bin } = geminiStandIn(t);
  const tmpDir = tempDir(t, "career-ops-gemini-prepare-");
  const fence = prepareGeminiFence({ binPath: bin, capabilities: CAPS.networkReadOnly, env: { SANDBOX_MOUNTS: "/a:/a" }, systemPoliciesDir: path.join(tmpDir, "none"), tmpDir });
  const file = path.join(fence.policyDir, "career-ops-fence.toml");
  assert.equal(fs.readFileSync(file, "utf8"), geminiPolicyToml(CAPS.networkReadOnly));
  assert.equal(fs.statSync(fence.policyDir).mode & 0o777, 0o700);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.equal(fence.env.SANDBOX_MOUNTS, `/a:/a,${fence.policyDir}:${fence.policyDir}:ro`);
  assert.equal(fence.env.GEMINI_CLI_NO_RELAUNCH, undefined, "Gemini's own relaunch is left alone where the group kill reaches it");
  fence.cleanup();
  fence.cleanup();
  assert.equal(fs.existsSync(fence.policyDir), false);
  const windows = prepareGeminiFence({ binPath: bin, capabilities: CAPS.localReadOnly, env: {}, systemPoliciesDir: path.join(tmpDir, "none"), tmpDir, platform: "win32" });
  t.after(windows.cleanup);
  assert.equal(windows.env.GEMINI_CLI_NO_RELAUNCH, "true", "on Windows the worker runs in the process career-ops can kill");
});

test("a refused preparation leaves no policy folder behind", { skip: !POSIX && "symlinked npm layout" }, (t) => {
  const tmpDir = tempDir(t, "career-ops-gemini-refused-");
  const system = tempDir(t, "career-ops-gemini-sys-");
  fs.writeFileSync(path.join(system, "org.toml"), "");
  const current = geminiStandIn(t).bin;
  const old = geminiStandIn(t, { version: "0.30.0" }).bin;
  const attempts = [
    { binPath: old, env: {}, systemPoliciesDir: path.join(tmpDir, "none") },
    { binPath: current, env: {}, systemPoliciesDir: system },
    { binPath: current, env: { GEMINI_SANDBOX: "lxc" }, systemPoliciesDir: path.join(tmpDir, "none") },
  ];
  const commaTmp = path.join(tmpDir, "Smith, John");
  fs.mkdirSync(commaTmp);
  assert.throws(
    () => prepareGeminiFence({ binPath: current, env: {}, systemPoliciesDir: path.join(tmpDir, "none"), capabilities: CAPS.localReadOnly, tmpDir: commaTmp, platform: "linux" }),
    /contains a comma/,
  );
  assert.deepEqual(fs.readdirSync(commaTmp), []);
  for (const attempt of attempts) {
    assert.throws(() => prepareGeminiFence({ ...attempt, capabilities: CAPS.localReadOnly, tmpDir }));
  }
  assert.deepEqual(fs.readdirSync(tmpDir).filter((n) => n.startsWith("career-ops-gemini-policy-")), []);
});

// ---- the spawn path --------------------------------------------------------------

test("spawnHeadlessCli starts Gemini under the record's policy and removes it after exit", { skip: !POSIX && "symlinked npm layout" }, async (t) => {
  const tmp = privateTmp(t);
  for (const [kind, capabilities] of [["pdf", capabilitiesFor("pdf")], ["fix-portal", capabilitiesFor("fix-portal")], ["unknown", capabilitiesFor("made-up-kind")]]) {
    const { bin, readRecord } = geminiStandIn(t);
    const child = spawnHeadlessCli(bin, ["-p", "PROMPT"], { cwd: tmp.dir, env: { ...process.env } }, { cliId: "gemini", capabilities });
    assert.equal(await closed(child), 0, kind);
    const { args, policy, sandboxMounts } = readRecord();
    assert.deepEqual(args.slice(0, 2), ["--approval-mode", "default"], kind);
    assert.deepEqual(args.slice(-2), ["-p", "PROMPT"], kind);
    assert.equal(args[args.indexOf("--policy") + 1], args[args.indexOf("--admin-policy") + 1], kind);
    assert.equal(policy, geminiPolicyToml(capabilities), `${kind}: the policy existed while the run did`);
    assert.ok(sandboxMounts.endsWith(":ro"), kind);
    assert.deepEqual(tmp.policyDirs(), [], `${kind}: the policy is removed once the run exits`);
  }
});

test("a spawn that throws after the policy is written removes it", { skip: !POSIX && "symlinked npm layout" }, (t) => {
  const tmp = privateTmp(t);
  const { bin } = geminiStandIn(t);
  // The argv guard throws after prepareGeminiFence has written the file.
  assert.throws(
    () => spawnHeadlessCli(bin, ["--yolo", "-p", "x"], { cwd: tmp.dir, env: { ...process.env } }, { cliId: "gemini", capabilities: CAPS.localReadOnly }),
    /gemini argv already spells "--yolo"/,
  );
  assert.deepEqual(tmp.policyDirs(), []);
});

test("spawnHeadlessCli refuses an old Gemini and an lxc sandbox before writing anything", { skip: !POSIX && "symlinked npm layout" }, (t) => {
  const tmp = privateTmp(t);
  const old = geminiStandIn(t, { version: "0.34.0" });
  assert.throws(
    () => spawnHeadlessCli(old.bin, ["-p", "x"], { cwd: tmp.dir, env: { ...process.env } }, { cliId: "gemini", capabilities: CAPS.localReadOnly }),
    /too old/,
  );
  const current = geminiStandIn(t);
  assert.throws(
    () => spawnHeadlessCli(current.bin, ["-p", "x"], { cwd: tmp.dir, env: { ...process.env, GEMINI_SANDBOX: "lxc" } }, { cliId: "gemini", capabilities: CAPS.workspaceWrite }),
    /LXC container/,
  );
  assert.deepEqual(tmp.policyDirs(), []);
});

test("the oversized-prompt check measures a Gemini launch instead of failing on it", { skip: !POSIX && "symlinked npm layout" }, (t) => {
  const { bin } = geminiStandIn(t);
  const root = tempDir(t, "career-ops-gemini-spill-");
  const fencing = { cliId: "gemini", capabilities: CAPS.localReadOnly };
  const buildArgs = (prompt) => ["-p", prompt];
  const small = spillOversizedPrompt({ prompt: "short", buildArgs, binPath: bin, fencing, root });
  assert.deepEqual(small, { spilled: false, args: ["-p", "short"] });
  const big = spillOversizedPrompt({ prompt: "x".repeat(200_000), buildArgs, binPath: bin, fencing, root });
  t.after(() => big.cleanup?.());
  assert.equal(big.spilled, true);
  assert.match(big.args[1], /Your complete task is in the file/);
});
