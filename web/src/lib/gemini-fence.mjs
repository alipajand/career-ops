/**
 * gemini-fence.mjs — the file-system half of fencing a Gemini CLI worker (#2507).
 *
 * cli-fencing.mjs decides what a Gemini worker may do (geminiPolicyToml) and
 * how the argv says so (fenceGeminiArgs). That module is imported by a client
 * component, so it cannot write files or read the environment. This one does:
 * it writes the policy file the argv points at, checks the conditions under
 * which Gemini would not apply it, and removes the file when the run ends.
 *
 * Gemini skips a `--policy` path that does not exist, and does not report it,
 * so a run whose policy file is missing or outranked would look fenced and not
 * be. Every condition this module can see before the run that would cause that
 * refuses to start the worker. A policy file Gemini finds but cannot read or
 * parse is reported only once Gemini is running; watchGeminiPolicyLoad stops
 * the worker when that happens.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { GEMINI_SYSTEM_POLICIES_DIRS, geminiPolicyToml } from "./cli-fencing.mjs";
import { assertGeminiVersionSupported } from "./cli-fencing-probe.mjs";

const POLICY_FILE_NAME = "career-ops-fence.toml";
const POLICY_DIR_PREFIX = "career-ops-gemini-policy-";
const GEMINI_POLICY_LOAD_ERROR = /Policy file error in career-ops-(?:fence\.toml|gemini-policy-)/;

/**
 * Where Gemini reads system policies on this platform.
 *
 * @param {NodeJS.Platform} [platform]
 * @returns {string}
 */
export function geminiSystemPoliciesDir(platform = process.platform) {
  return platform === "darwin" || platform === "win32"
    ? GEMINI_SYSTEM_POLICIES_DIRS[platform]
    : GEMINI_SYSTEM_POLICIES_DIRS.default;
}

/**
 * Refuse when the machine has system (admin-tier) Gemini policies.
 *
 * With any `.toml` there, Gemini ignores `--admin-policy` and ranks those
 * policies above the fence, so they can allow what the fence denies. They are
 * set by whoever administers the machine; career-ops leaves them alone and
 * does not start a worker it cannot vouch for. A directory that does not exist,
 * or holds no policy file, is the normal case.
 *
 * Any other read failure refuses too: if the directory cannot be listed,
 * career-ops cannot know whether Gemini will find policies in it.
 *
 * @param {string} dir
 */
export function assertNoGeminiSystemPolicies(dir) {
  let entries;
  try {
    entries = fs.readdirSync(dir);
  } catch (error) {
    if (/** @type {NodeJS.ErrnoException} */ (error).code === "ENOENT") return;
    throw new Error(
      `career-ops could not check Gemini CLI's system policy folder (${dir}): ${/** @type {Error} */ (error).message}. ` +
        "It will not start a Gemini worker without knowing whether those policies override its restrictions.",
    );
  }
  if (entries.some((name) => name.endsWith(".toml"))) {
    throw new Error(
      `Gemini CLI has system policies in ${dir}. Gemini ranks them above the restrictions career-ops sets for ` +
        "each worker, so career-ops will not start a Gemini worker on this machine. Choose another CLI in Config.",
    );
  }
}

/**
 * Refuse a Gemini sandbox the policy file cannot be made visible inside.
 *
 * With a container sandbox, Gemini relaunches itself where only the project
 * folder and the paths in SANDBOX_MOUNTS are mounted. prepareGeminiFence adds
 * the policy folder to SANDBOX_MOUNTS, which docker, podman and runsc honor.
 * `lxc` does not read SANDBOX_MOUNTS, so inside it the policy path would not
 * exist and Gemini would run without it.
 *
 * `GEMINI_SANDBOX` is checked here because Gemini gives it precedence over
 * both the `--sandbox` flag and settings.json; assertNoGeminiLxcSettings
 * covers settings.json.
 *
 * @param {NodeJS.ProcessEnv} env
 */
export function assertGeminiSandboxSupported(env) {
  const sandbox = (env.GEMINI_SANDBOX ?? "").trim().toLowerCase();
  if (sandbox === "lxc") {
    throw new Error(
      "GEMINI_SANDBOX=lxc runs Gemini CLI in an LXC container that cannot see the policy file career-ops " +
        "restricts each worker with. Unset GEMINI_SANDBOX or use docker or podman to run Gemini from career-ops.",
    );
  }
}

/**
 * Settings files Gemini reads at startup, in the order it merges them.
 *
 * @param {{env: NodeJS.ProcessEnv, cwd: string, platform?: NodeJS.Platform}} options
 * @returns {string[]}
 */
export function geminiSettingsFiles({ env, cwd, platform = process.platform }) {
  const systemSettings =
    env.GEMINI_CLI_SYSTEM_SETTINGS_PATH ||
    (platform === "darwin"
      ? "/Library/Application Support/GeminiCli/settings.json"
      : platform === "win32"
        ? "C:\\ProgramData\\gemini-cli\\settings.json"
        : "/etc/gemini-cli/settings.json");
  const systemDefaults = env.GEMINI_CLI_SYSTEM_DEFAULTS_PATH || path.join(path.dirname(systemSettings), "system-defaults.json");
  const home = env.GEMINI_CLI_HOME || (platform === "win32" ? env.USERPROFILE : env.HOME) || os.homedir();
  return [systemDefaults, path.join(home, ".gemini", "settings.json"), path.join(cwd, ".gemini", "settings.json"), systemSettings];
}

/**
 * Refuse when a Gemini settings file may choose the lxc sandbox.
 *
 * Settings choose a sandbox only when GEMINI_SANDBOX is unset (Gemini gives
 * the variable precedence), so a set variable makes this check unnecessary.
 * Gemini can also read GEMINI_SANDBOX from a .env file, so those are checked
 * too. Any settings file that mentions `"lxc"` as a JSON string refuses,
 * without parsing: Gemini accepts comments in settings, and a false refusal
 * here costs less than an unfenced run. A file that cannot be read is skipped,
 * as Gemini skips it. This is a text match, not Gemini's own parser: a value
 * spelled with JSON escapes gets past it.
 *
 * @param {{env: NodeJS.ProcessEnv, cwd: string, platform?: NodeJS.Platform}} options
 */
export function assertNoGeminiLxcSettings({ env, cwd, platform = process.platform }) {
  if ((env.GEMINI_SANDBOX ?? "").trim()) return;
  const home = env.GEMINI_CLI_HOME || (platform === "win32" ? env.USERPROFILE : env.HOME) || os.homedir();
  const checks = [
    ...geminiSettingsFiles({ env, cwd, platform }).map((file) => ({ file, choosesLxc: (text) => settingsChooseLxc(text, env) })),
    ...geminiEnvFiles(cwd, home).map((file) => ({ file, choosesLxc: (text) => /^\s*(?:export\s+)?GEMINI_SANDBOX\s*=\s*["']?\s*lxc\b/im.test(text) })),
  ];
  for (const { file, choosesLxc } of checks) {
    let text;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    if (choosesLxc(text)) {
      throw new Error(
        `${file} may choose the lxc sandbox. An LXC container cannot see the policy file career-ops restricts each ` +
          "Gemini CLI worker with, so career-ops will not start one. Remove lxc from that file or set GEMINI_SANDBOX " +
          "to docker, podman or false for career-ops.",
      );
    }
  }
}

/**
 * A settings file names lxc outright, or names a variable for a sandbox
 * value that holds lxc in `env` (Gemini expands `$VAR` in settings strings).
 *
 * @param {string} text
 * @param {NodeJS.ProcessEnv} env
 */
function settingsChooseLxc(text, env) {
  if (/"lxc"/i.test(text)) return true;
  for (const match of text.matchAll(/"(?:sandbox|command)"\s*:\s*"\$\{?(\w+)\}?"/g)) {
    if ((env[match[1]] ?? "").trim().toLowerCase() === "lxc") return true;
  }
  return false;
}

/**
 * The .env files Gemini may load GEMINI_SANDBOX from: `.gemini/.env` and
 * `.env` in the working folder and each parent, then the same two in the
 * home folder. Gemini loads only the first it finds, and only trusted
 * folders' `.gemini/.env`; checking all of them can only refuse more.
 *
 * @param {string} cwd
 * @param {string} home
 * @returns {string[]}
 */
function geminiEnvFiles(cwd, home) {
  const files = [];
  for (let dir = path.resolve(cwd); ; dir = path.dirname(dir)) {
    files.push(path.join(dir, ".gemini", ".env"), path.join(dir, ".env"));
    if (path.dirname(dir) === dir) break;
  }
  files.push(path.join(home, ".gemini", ".env"), path.join(home, ".env"));
  return files;
}

/**
 * The folder to create the per-run policy folder in.
 *
 * On macOS the strict Seatbelt profiles let Gemini read under /private but
 * not under an arbitrary TMPDIR, so a temp folder elsewhere is swapped for
 * /private/tmp. Gemini reports a policy it cannot read and keeps running
 * (see watchGeminiPolicyLoad), which is why this does not wait for that.
 *
 * @param {string} tmpDir
 * @param {NodeJS.Platform} [platform]
 * @returns {string}
 */
export function geminiPolicyParentDir(tmpDir, platform = process.platform) {
  const real = fs.realpathSync(tmpDir);
  if (platform === "darwin" && !real.startsWith("/private/")) return "/private/tmp";
  return real;
}

/**
 * Stop a Gemini worker that reports it could not use the career-ops policy.
 *
 * Gemini treats an unreadable policy file, a TOML error and a schema error
 * alike: it prints "[TIER] Policy file error in <name>" to stderr and runs
 * without that file. The name is the policy file, or the policy folder when
 * the folder itself could not be read. Gemini prints it before its first
 * model request, and the worker is killed as soon as it arrives. That is a
 * race with the model's first reply rather than a guarantee, but the kill has
 * a whole model round trip to win.
 *
 * Gemini runs the worker in a child of the process career-ops started (it
 * re-launches itself, and a sandbox adds another level), so `child` must be
 * one whose kill() signals its process group, as spawnHeadlessCli arranges
 * on POSIX. On Windows prepareGeminiFence turns the re-launch off instead,
 * and a Gemini sandbox child there is out of reach. A container sandbox runs
 * outside the group on every platform; the policy folder is mounted into it
 * (withGeminiPolicyMount).
 *
 * @param {import("node:child_process").ChildProcess} child
 */
export function watchGeminiPolicyLoad(child) {
  if (!child.stderr) return;
  let tail = "";
  const onData = (/** @type {Buffer|string} */ chunk) => {
    tail = (tail + String(chunk)).slice(-4096);
    if (!GEMINI_POLICY_LOAD_ERROR.test(tail)) return;
    child.stderr?.off("data", onData);
    child.kill("SIGKILL");
  };
  child.stderr.on("data", onData);
}

/**
 * Add the policy folder to SANDBOX_MOUNTS, read-only, at the same path.
 *
 * Has no effect unless Gemini starts a container sandbox: only that code path
 * reads the variable. On Windows the drive letter's colon breaks Gemini's
 * `from:to:opts` parsing, and Gemini then refuses to start the container
 * ("must be absolute"), which fails closed rather than open.
 *
 * @param {string|undefined} existing
 * @param {string} dir
 * @returns {string}
 */
export function withGeminiPolicyMount(existing, dir) {
  const mount = `${dir}:${dir}:ro`;
  return existing && existing.trim() ? `${existing},${mount}` : mount;
}

/**
 * @typedef {Object} GeminiFence
 * @property {string} policyDir - The folder to pass to fenceArgs as geminiPolicyDir.
 * @property {NodeJS.ProcessEnv} env - The environment to spawn Gemini with.
 * @property {() => void} cleanup - Removes the policy folder. Call once the child has exited.
 */

/**
 * Check that Gemini will apply a fence, then write it.
 *
 * The policy goes in a fresh folder from mkdtemp, which only the current user
 * can enter (mode 0700 on POSIX), so another local account cannot swap the file
 * between this write and Gemini's read. The folder name is random per run, so
 * two concurrent workers never share or delete each other's policy.
 *
 * The folder path must not contain a comma. Gemini splits `--policy` and
 * SANDBOX_MOUNTS on commas, so the run would get neither (a Windows profile
 * folder such as "Smith, John" puts one in the temp path).
 *
 * On Windows, GEMINI_CLI_NO_RELAUNCH keeps Gemini from re-running itself in a
 * child process. spawnHeadlessCli has no process-group kill there, so without
 * it watchGeminiPolicyLoad would stop the parent and leave that child running.
 *
 * @param {{binPath: string, capabilities: import("./worker-capabilities.mjs").Capabilities, env?: NodeJS.ProcessEnv, cwd?: string, systemPoliciesDir?: string, tmpDir?: string, platform?: NodeJS.Platform}} options
 * @returns {GeminiFence}
 */
export function prepareGeminiFence({
  binPath,
  capabilities,
  env = process.env,
  cwd = process.cwd(),
  systemPoliciesDir = geminiSystemPoliciesDir(),
  tmpDir = os.tmpdir(),
  platform = process.platform,
}) {
  assertGeminiVersionSupported(binPath, env);
  assertNoGeminiSystemPolicies(systemPoliciesDir);
  assertGeminiSandboxSupported(env);
  assertNoGeminiLxcSettings({ env, cwd, platform });

  // realpath: on macOS os.tmpdir() is a symlink into /private, and a container
  // mount needs the real path.
  const parent = geminiPolicyParentDir(tmpDir, platform);
  if (parent.includes(",")) throw commaInPathError(parent);
  const policyDir = fs.realpathSync(fs.mkdtempSync(path.join(parent, POLICY_DIR_PREFIX)));
  try {
    if (policyDir.includes(",")) throw commaInPathError(policyDir);
    fs.writeFileSync(path.join(policyDir, POLICY_FILE_NAME), geminiPolicyToml(capabilities), { mode: 0o600, flag: "wx" });
  } catch (error) {
    fs.rmSync(policyDir, { recursive: true, force: true });
    throw error;
  }

  let cleaned = false;
  return {
    policyDir,
    env: {
      ...env,
      ...(platform === "win32" ? { GEMINI_CLI_NO_RELAUNCH: "true" } : {}),
      SANDBOX_MOUNTS: withGeminiPolicyMount(env.SANDBOX_MOUNTS, policyDir),
    },
    cleanup: () => {
      if (cleaned) return;
      cleaned = true;
      try {
        fs.rmSync(policyDir, { recursive: true, force: true });
      } catch {
        /* best-effort: a leftover policy file restricts nothing it should not */
      }
    },
  };
}

/** @param {string} dir */
function commaInPathError(dir) {
  return new Error(
    `The temp folder career-ops writes Gemini CLI's policy to (${dir}) contains a comma. Gemini splits policy paths on ` +
      "commas, so it would not find the policy and would run unrestricted. Set TMPDIR (TEMP on Windows) to a folder " +
      "without a comma for career-ops.",
  );
}
