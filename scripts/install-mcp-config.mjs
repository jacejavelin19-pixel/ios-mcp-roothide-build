#!/usr/bin/env node
/**
 * One-command host MCP configuration installer for ios-mcp.
 * Supports Claude Desktop, Claude Code, Codex (.codex/config.toml & mcp.json),
 * OpenCode, VS Code, and Antigravity (.gemini/config/mcp_config.json).
 *
 * Usage:
 *   node scripts/install-mcp-config.mjs --url http://127.0.0.1:8090/mcp --client all
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";

function parseArgs(argv) {
  const opts = {
    url: process.env.IOS_MCP_URL || "http://127.0.0.1:8090/mcp",
    client: "all",
    name: "ios-mcp",
    token: process.env.IOS_MCP_AUTH_TOKEN || "",
    dryRun: false,
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--url" && argv[i + 1]) {
      opts.url = argv[++i];
      delete opts.host;
    } else if (a === "--host" && argv[i + 1]) {
      opts.host = argv[++i];
    } else if (a === "--port" && argv[i + 1]) {
      opts.port = argv[++i];
    } else if (a === "--token" && argv[i + 1]) {
      opts.token = argv[++i];
    } else if (a === "--client" && argv[i + 1]) opts.client = argv[++i].toLowerCase();
    else if (a === "--name" && argv[i + 1]) opts.name = argv[++i];
    else if (a === "--dry-run") opts.dryRun = true;
    else throw new Error("Unknown or incomplete argument: " + a);
  }
  if (opts.port !== undefined && (!/^\d+$/.test(opts.port) || +opts.port < 1 || +opts.port > 65535)) {
    throw new Error("Port must be in 1..65535");
  }
  if (opts.host !== undefined) {
    const host = opts.host.includes(":") && !opts.host.startsWith("[") ? "[" + opts.host + "]" : opts.host;
    opts.url = new URL("http://" + host + ":" + (opts.port || "8090") + "/mcp").href;
  } else if (opts.port !== undefined) {
    const url = new URL(opts.url);
    url.port = opts.port;
    opts.url = url.href;
  }
  return opts;
}

function getClientPaths() {
  const home = os.homedir();
  const isWin = process.platform === "win32";
  const isMac = process.platform === "darwin";
  const appData = process.env.APPDATA || path.join(home, "AppData", "Roaming");

  return {
    claude: isWin
      ? path.join(appData, "Claude", "claude_desktop_config.json")
      : isMac
      ? path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
      : path.join(home, ".config", "Claude", "claude_desktop_config.json"),
    "claude-code": path.join(home, ".claude.json"),
    codex: path.join(home, ".codex", "config.toml"),
    opencode: path.join(home, ".config", "opencode", "opencode.json"),
    vscode: isWin
      ? path.join(appData, "Code", "User", "mcp.json")
      : isMac
      ? path.join(home, "Library", "Application Support", "Code", "User", "mcp.json")
      : path.join(home, ".config", "Code", "User", "mcp.json"),
    antigravity: path.join(home, ".gemini", "config", "mcp_config.json"),
  };
}

function readConfig(file) {
  try {
    return fs.readFileSync(file, "utf8").replace(/^\uFEFF/, "");
  } catch (error) {
    if (error.code === "ENOENT") return undefined;
    throw error;
  }
}

function writeConfig(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const prior = fs.lstatSync(file, { throwIfNoEntry: false });
  if (prior && !prior.isFile()) throw new Error("Expected a regular config file: " + file);
  const temp = path.join(path.dirname(file), "." + randomUUID() + ".tmp");
  const fd = fs.openSync(temp, "wx", 0o600);
  try {
    try {
      fs.writeFileSync(fd, text, "utf8");
      if (prior && process.platform !== "win32") fs.fchmodSync(fd, prior.mode & 0o777);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temp, file);
  } catch (error) {
    fs.rmSync(temp, { force: true });
    throw error;
  }
}

function configMap(value, label) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Expected an object at " + label);
  }
  return value;
}

function updateTomlConfig(filePath, serverName, url, dryRun = false) {
  let content = readConfig(filePath) ?? "";
  const quote = (value) => JSON.stringify(value).replace(/\u007f/g, "\\u007f");
  const key = /^[A-Za-z0-9_-]+$/.test(serverName) ? serverName : quote(serverName);
  const newline = content.includes("\r\n") ? "\r\n" : "\n";
  if (/"""|'''/.test(content)) throw new Error("Multiline TOML requires a parser");
  const lines = content.split(newline);
  let inside = false, seen = false, updated = false;
  for (let i = 0; i < lines.length; ++i) {
    const line = lines[i];
    if (/^\s*\[/.test(line)) {
      const table = line.match(/^\s*\[\s*([^\]]+?)\s*\]\s*(?:#.*)?$/);
      if (!table) throw new Error("Unsupported TOML table");
      const parts = table[1].match(/^(?:mcp_servers|"mcp_servers"|'mcp_servers')\s*\.\s*(.+)$/);
      inside = false;
      if (parts) {
        const name = parts[1].trim();
        if (name.startsWith('"') && /^"(?:\\.|[^"\\])*"$/.test(name)) {
          inside = JSON.parse(name) === serverName;
        } else if (/^'[^']*'$/.test(name)) {
          inside = name.slice(1, -1) === serverName;
        } else {
          inside = /^[A-Za-z0-9_-]+$/.test(name) && name === serverName;
        }
      }
      if (inside && seen) throw new Error("Duplicate server table");
      if (inside) seen = true;
    } else if (inside && /^\s*(?:url|"url"|'url')\s*=/.test(line)) {
      const field = line.match(/^(\s*(?:url|"url"|'url')\s*=\s*)(?:"(?:\\.|[^"\\])*"|'[^']*')(\s*(?:#.*)?)$/);
      if (!field || updated) throw new Error("Ambiguous server URL");
      lines[i] = field[1] + quote(url) + field[2];
      updated = true;
    }
  }
  if (seen && !updated) throw new Error("Existing server has no simple URL");
  content = lines.join(newline);
  if (!seen) content += newline + "[mcp_servers." + key + "]" + newline + "url = " + quote(url) + newline;
  if (!dryRun) writeConfig(filePath, content);
  return { clientFile: filePath, updated: !dryRun, entry: { url } };
}

function updateJsonConfig(filePath, target, serverName, url, dryRun = false, token = "") {
  const text = readConfig(filePath);
  const obj = text === undefined ? {} : configMap(JSON.parse(text), filePath);
  if (serverName === "__proto__") throw new Error("Unsupported server name");
  const authHeaders = token ? { Authorization: `Bearer ${token}` } : undefined;
  let entry;
  if (target === "opencode") {
    if (obj.mcp === undefined) obj.mcp = {};
    configMap(obj.mcp, "mcp");
    if (obj.mcp.servers !== undefined) configMap(obj.mcp.servers, "mcp.servers");
    const cfg = { type: "remote", url, oauth: false, ...(authHeaders ? { headers: authHeaders } : {}) };
    if (obj.mcp.servers && typeof obj.mcp.servers === "object") {
      obj.mcp.servers[serverName] = cfg;
      entry = obj.mcp.servers[serverName];
    } else {
      obj.mcp[serverName] = cfg;
      entry = obj.mcp[serverName];
    }
  } else if (target === "claude" && process.platform === "win32") {
    if (obj.mcpServers === undefined) obj.mcpServers = {};
    configMap(obj.mcpServers, "mcpServers");
    const args = [
      path.join(path.dirname(process.execPath), "node_modules", "npm", "bin", "npx-cli.js"),
      "-y",
      "mcp-remote",
      url,
      "--allow-http",
    ];
    if (!fs.existsSync(args[0])) throw new Error("Bundled npm CLI not found: " + args[0]);
    if (token) args.push("--header", `Authorization: Bearer ${token}`);
    obj.mcpServers[serverName] = {
      command: process.execPath,
      args,
    };
    entry = obj.mcpServers[serverName];
  } else {
    const rootKey = target === "vscode" ? "servers" : "mcpServers";
    if (obj[rootKey] === undefined) obj[rootKey] = {};
    configMap(obj[rootKey], rootKey);
    obj[rootKey][serverName] = target === "antigravity"
      ? { url, ...(authHeaders ? { headers: authHeaders } : {}) }
      : { type: "streamable-http", url, ...(authHeaders ? { headers: authHeaders } : {}) };
    entry = obj[rootKey][serverName];
  }
  if (!dryRun) writeConfig(filePath, JSON.stringify(obj, null, 2) + "\n");
  return { clientFile: filePath, updated: !dryRun, entry };
}

function main() {
  const opts = parseArgs(process.argv);
  const paths = getClientPaths();
  const targets =
    opts.client === "all"
      ? Object.keys(paths)
      : opts.client.split(",").map((s) => s.trim());
  for (const target of targets) {
    if (!Object.prototype.hasOwnProperty.call(paths, target)) throw new Error("Unknown client: " + target);
  }

  const results = [];
  for (const target of targets) {
    const filePath = paths[target];
    if (target === "all") continue;
    if (opts.client === "all" && !fs.existsSync(path.dirname(filePath)) && target !== "claude-code") {
      continue;
    }
    const res =
      target === "codex"
        ? updateTomlConfig(filePath, opts.name, opts.url, opts.dryRun)
        : updateJsonConfig(filePath, target, opts.name, opts.url, opts.dryRun, opts.token);
    results.push({ client: target, ...res });
  }
  console.log(JSON.stringify({ ok: true, url: opts.url, results }, null, 2));
}

main();
